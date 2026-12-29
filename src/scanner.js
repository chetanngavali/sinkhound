import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { walkTarget, detectLanguage } from './walker.js';
import {
  analyzeFileContext,
  detectSanitizer,
  findTaintedReference,
  getSuppressionStatus,
  hasDirectTaintSource,
  isTestLikePath,
} from './analyzer.js';
import { isPositionInString } from './syntax.js';
import { buildCrossFileTaint } from './taint.js';
import { buildCallGraph } from './callgraph.js';
import {
  analyzeReachability,
  getReachabilityForFinding,
  summarizeReachability,
} from './reachability.js';
import { verifyFinding, summarizeVerification } from './verifier.js';
import { buildClassificationSummary } from './classifier.js';
import { maskSecret } from './entropy.js';
import {
  getRules,
  SEVERITY_RANK,
  SEVERITY_WEIGHT,
} from './rules/index.js';
import { loadConfig } from './config.js';

const PACKAGE_JSON = JSON.parse(
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
);
export const VERSION = PACKAGE_JSON.version;

// Rules whose match anchor must be real executable code (not inside a JS/TS string literal)
const CODE_ONLY_RULE_IDS = new Set([
  'INJ-003',
  'INJ-004',
  'INJ-005',
  'INJ-006',
]);

function downgradeConfidence(level) {
  if (level === 'high') return 'medium';
  return 'low';
}

/**
 * Build a line-start offset index for O(log n) offset -> line/column conversion.
 * @param {string} text
 * @returns {number[]}
 */
function buildLineOffsets(text) {
  const offsets = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) {
      offsets.push(i + 1);
    }
  }
  return offsets;
}

/**
 * Convert a character offset into 1-indexed { line, column }.
 * @param {number[]} lineOffsets
 * @param {number} offset
 */
function offsetToLineCol(lineOffsets, offset) {
  let lo = 0;
  let hi = lineOffsets.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineOffsets[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const lineIndex = Math.max(0, lo - 1);
  return {
    line: lineIndex + 1,
    column: offset - lineOffsets[lineIndex] + 1,
  };
}

function computeFingerprint(ruleId, relativePath, lineText) {
  const normalized = lineText.trim().replace(/\s+/g, ' ');
  return crypto
    .createHash('sha256')
    .update(`${ruleId}|${relativePath}|${normalized}`)
    .digest('hex')
    .slice(0, 16);
}

function maskLineIfNeeded(lineText, matchText, shouldMask) {
  if (!shouldMask || !matchText) return lineText;
  const masked = maskSecret(matchText);
  return lineText.split(matchText).join(masked);
}

function computeScoreAndGrade(counts, filesScanned) {
  const rawPenalty =
    counts.critical * SEVERITY_WEIGHT.critical +
    counts.high * SEVERITY_WEIGHT.high +
    counts.medium * SEVERITY_WEIGHT.medium +
    counts.low * SEVERITY_WEIGHT.low;

  // Mild scaling so large repos aren't penalized identically to 1-file scripts
  const scale = filesScanned > 25 ? Math.max(0.55, 1 - Math.log10(filesScanned / 25) * 0.25) : 1;
  const score = Math.max(0, Math.min(100, Math.round(100 - rawPenalty * scale)));

  let grade = 'F';
  if (score >= 97 && counts.critical === 0 && counts.high === 0) grade = 'A+';
  else if (score >= 90 && counts.critical === 0) grade = 'A';
  else if (score >= 78) grade = 'B';
  else if (score >= 60) grade = 'C';
  else if (score >= 40) grade = 'D';
  else grade = 'F';

  return { score, grade };
}

/**
 * Scan a single in-memory source string against active rules.
 * Exported for programmatic usage and unit testing.
 */
export function scanSource(content, options = {}) {
  const {
    filePath = 'stdin.js',
    relativePath = filePath,
    language = detectLanguage(filePath),
    rules = getRules(),
    showSecrets = false,
  } = options;

  const ctx = analyzeFileContext(content, language);
  const rawJoined = ctx.rawLines.join('\n');
  const codeJoined = ctx.codeLines.join('\n');
  const rawOffsets = buildLineOffsets(rawJoined);
  const codeOffsets = buildLineOffsets(codeJoined);

  const findings = [];
  const seen = new Set();
  let suppressed = 0;
  let expiredSuppressions = 0;
  const suppressedDetails = [];
  const inTestFile = isTestLikePath(relativePath);

  for (const rule of rules) {
    if (
      rule.languages &&
      !rule.languages.includes('*') &&
      !rule.languages.includes(language)
    ) {
      continue;
    }

    const useRaw = Boolean(rule.scanComments);
    const haystack = useRaw ? rawJoined : codeJoined;
    const offsets = useRaw ? rawOffsets : codeOffsets;

    const flags = rule.pattern.flags.includes('g')
      ? rule.pattern.flags
      : `${rule.pattern.flags}g`;
    const regex = new RegExp(rule.pattern.source, flags);

    let match;
    while ((match = regex.exec(haystack)) !== null) {
      if (match[0].length === 0) {
        regex.lastIndex += 1;
        continue;
      }

      const start = offsetToLineCol(offsets, match.index);
      const lineText = ctx.rawLines[start.line - 1] ?? '';

      const inStringLiteral =
        !useRaw && ctx.tokens.length > 0
          ? isPositionInString(ctx.tokens, rawOffsets, start.line, start.column)
          : false;

      // Avoid false positives when code-execution patterns appear strictly inside JS/TS string literals
      if (inStringLiteral && (rule.codeOnly || CODE_ONLY_RULE_IDS.has(rule.id))) {
        continue;
      }

      const sup = getSuppressionStatus(ctx.inlineIgnores, start.line, rule.id);
      if (sup.active) {
        suppressed += 1;
        suppressedDetails.push({
          ruleId: rule.id,
          file: relativePath,
          line: start.line,
          reason: sup.reason || 'inline-ignore',
          ...(sup.expires ? { expires: sup.expires } : {}),
        });
        continue;
      }
      if (sup.expired) {
        expiredSuppressions += 1;
      }

      if (typeof rule.validate === 'function') {
        const ok = rule.validate(match, {
          filePath,
          relativePath,
          language,
          line: start.line,
          column: start.column,
          lineText,
          codeLineText: ctx.codeLines[start.line - 1] ?? '',
          codeLines: ctx.codeLines,
          scopeId: ctx.scopeIds ? ctx.scopeIds[start.line - 1] : null,
          taintedVars: ctx.taintedVars,
          inStringLiteral,
          inTestFile,
        });
        if (!ok) continue;
      }

      const dedupeKey = `${rule.id}:${start.line}:${start.column}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      const maskIndex = rule.maskGroup ?? 1;
      const secretValue = match[maskIndex] || match[1] || match[0];
      const shouldMask = Boolean(rule.maskMatch) && !showSecrets;
      const snippet = maskLineIfNeeded(lineText, secretValue, shouldMask);
      const maskedValue = shouldMask ? maskSecret(secretValue) : null;
      const matchedPreview = shouldMask
        ? (rule.maskGroup ? match[0].split(secretValue).join(maskedValue).slice(0, 120) : maskedValue)
        : match[0].slice(0, 120);

      // Taint detection boosts confidence; recognized sanitizers downgrade confidence
      let tainted = false;
      let taintSource = null;
      let sanitized = false;
      let sanitizer = null;
      let taintChain = null;
      let confidence = rule.confidence;
      if (rule.taintBoost) {
        const codeLine = ctx.codeLines[start.line - 1] ?? '';
        const inlineSanitizer = detectSanitizer(codeLine, language);
        if (hasDirectTaintSource(codeLine, language)) {
          if (inlineSanitizer) {
            sanitized = true;
            sanitizer = inlineSanitizer;
            taintSource = `sanitized by ${inlineSanitizer}`;
            confidence = downgradeConfidence(confidence);
          } else {
            tainted = true;
            taintSource = 'direct request/user input';
            taintChain = ['request/user input'];
            confidence = 'high';
          }
        } else {
          const taintRef = findTaintedReference(
            codeLine,
            ctx.taintedVars,
            ctx.scopeIds ? ctx.scopeIds[start.line - 1] : null,
          );
          if (taintRef && taintRef.line <= start.line) {
            if (inlineSanitizer || taintRef.sanitized) {
              sanitized = true;
              sanitizer = inlineSanitizer || taintRef.sanitizer;
              taintSource = `${taintRef.name} sanitized by ${sanitizer} (line ${taintRef.line})`;
              taintChain = taintRef.chain || null;
              confidence = downgradeConfidence(confidence);
            } else {
              tainted = true;
              taintSource = `${taintRef.name} ← ${taintRef.source} (line ${taintRef.line})`;
              taintChain = taintRef.chain || null;
              confidence = 'high';
            }
          }
        }
      }

      const rawMatchLen = Math.max(1, match[0].split(/\r?\n/)[0].length);
      const lenDelta = shouldMask && maskedValue ? snippet.length - lineText.length : 0;
      const matchLength = Math.min(
        Math.max(1, rawMatchLen + lenDelta),
        Math.max(1, snippet.length - start.column + 1),
      );

      // 1 line of surrounding context for rich terminal & HTML code frames
      const contextBefore = start.line > 1
        ? [{ line: start.line - 1, text: ctx.rawLines[start.line - 2] }]
        : [];
      const contextAfter = start.line < ctx.rawLines.length
        ? [{ line: start.line + 1, text: ctx.rawLines[start.line] }]
        : [];

      const finding = {
        ruleId: rule.id,
        title: rule.title,
        category: rule.category,
        severity: rule.severity,
        confidence,
        cwe: rule.cwe,
        owasp: rule.owasp,
        file: relativePath,
        absolutePath: filePath,
        language,
        line: start.line,
        column: start.column,
        endColumn: start.column + matchLength,
        snippet,
        match: matchedPreview,
        message: rule.message,
        remediation: rule.remediation,
        tainted,
        taintSource,
        taintChain,
        sanitized,
        sanitizer,
        inTestFile,
        ...(sup.expired ? { expiredSuppression: true, suppressionExpires: sup.expires } : {}),
        fingerprint: computeFingerprint(rule.id, relativePath, lineText),
        contextBefore: shouldMask ? [] : contextBefore,
        contextAfter: shouldMask ? [] : contextAfter,
      };

      finding.verification = verifyFinding(finding, ctx);
      findings.push(finding);
    }
  }

  return { findings, suppressed, expiredSuppressions, suppressedDetails };
}

/**
 * Load a baseline file containing previously acknowledged fingerprints.
 * @param {string} baselinePath
 * @returns {Set<string>}
 */
export function loadBaseline(baselinePath) {
  const resolved = path.resolve(baselinePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Baseline file not found: ${resolved}`);
  }
  const parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  const list = Array.isArray(parsed) ? parsed : parsed.fingerprints || [];
  return new Set(list.filter((item) => typeof item === 'string'));
}

/**
 * Write fingerprints of current findings to a baseline file.
 * @param {string} baselinePath
 * @param {object} report
 */
export function writeBaseline(baselinePath, report) {
  const resolved = path.resolve(baselinePath);
  const fingerprints = [...new Set(report.findings.map((f) => f.fingerprint))].sort();
  const payload = {
    tool: 'sinkhound',
    generatedAt: new Date().toISOString(),
    count: fingerprints.length,
    fingerprints,
  };
  fs.writeFileSync(resolved, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  return { path: resolved, count: fingerprints.length };
}

/**
 * Compare a current scan report against a previous JSON report using finding fingerprints.
 * @param {object} currentReport
 * @param {object} previousReport
 * @param {string|null} [previousFile=null]
 */
export function compareReports(currentReport, previousReport, previousFile = null) {
  const prevFindings = Array.isArray(previousReport?.findings) ? previousReport.findings : [];
  const currFindings = Array.isArray(currentReport?.findings) ? currentReport.findings : [];
  const prevSet = new Set(prevFindings.map((f) => f.fingerprint).filter(Boolean));
  const currSet = new Set(currFindings.map((f) => f.fingerprint).filter(Boolean));

  const newFindings = currFindings.filter((f) => !prevSet.has(f.fingerprint));
  const fixedFindings = prevFindings.filter((f) => !currSet.has(f.fingerprint));
  const unchangedCount = currFindings.length - newFindings.length;

  return {
    previousFile,
    previousTotal: prevFindings.length,
    currentTotal: currFindings.length,
    newCount: newFindings.length,
    fixedCount: fixedFindings.length,
    unchangedCount,
    newFingerprints: newFindings.map((f) => f.fingerprint),
    fixedFingerprints: fixedFindings.map((f) => f.fingerprint),
  };
}

/**
 * Resolve modified and untracked files in a Git repository for --changed-only scans.
 * @param {string} targetDir
 * @returns {Set<string>} normalized absolute file paths
 */
export function getChangedFiles(targetDir) {
  const resolvedDir = path.resolve(targetDir);
  const rootRes = spawnSync('git', ['rev-parse', '--show-toplevel'], {
    cwd: resolvedDir,
    encoding: 'utf8',
  });
  if (rootRes.status !== 0) {
    throw new Error('--changed-only requires a Git repository.');
  }
  const repoRoot = rootRes.stdout.trim();
  const diffRes = spawnSync('git', ['diff', '--name-only', 'HEAD'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
  const untrackedRes = spawnSync('git', ['ls-files', '--others', '--exclude-standard'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });

  const changed = new Set();
  for (const output of [diffRes.stdout || '', untrackedRes.stdout || '']) {
    for (const line of output.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      changed.add(path.normalize(path.resolve(repoRoot, trimmed)));
    }
  }
  return changed;
}

/**
 * Scan a directory or file target and produce a complete structured report.
 * @param {string} targetPath
 * @param {object} [userOptions]
 */
export function scan(targetPath = '.', userOptions = {}) {
  const startedAt = Date.now();
  const resolvedTarget = path.resolve(targetPath);

  if (!fs.existsSync(resolvedTarget)) {
    throw new Error(`Target path does not exist: ${resolvedTarget}`);
  }

  const stat = fs.statSync(resolvedTarget);
  const configRoot = stat.isDirectory() ? resolvedTarget : path.dirname(resolvedTarget);
  const { config, configPath } = loadConfig(configRoot, userOptions.configPath || null);

  const merged = {
    ...config,
    ...Object.fromEntries(
      Object.entries(userOptions).filter(([, value]) => value !== undefined),
    ),
  };

  const activeRules = getRules({
    minSeverity: merged.minSeverity,
    categories: merged.categories,
    includeRules: merged.includeRules,
    excludeRules: merged.excludeRules,
  });

  const walkResult = walkTarget(resolvedTarget, {
    exclude: merged.exclude || [],
    useGitignore: merged.useGitignore !== false,
    maxFileSize: merged.maxFileSize || 1024 * 1024,
  });

  const changedSet = merged.changedOnly ? getChangedFiles(configRoot) : null;
  const baselineSet = merged.baseline ? loadBaseline(merged.baseline) : null;

  const loadedFiles = [];
  for (const file of walkResult.files) {
    if (changedSet && !changedSet.has(path.normalize(file.path))) {
      continue;
    }
    let content;
    try {
      content = fs.readFileSync(file.path, 'utf8');
    } catch {
      continue;
    }
    loadedFiles.push({ ...file, content });
  }

  // Build cross-file JS/TS taint links and project-wide call graph / reachability
  const { sinkLinks } = buildCrossFileTaint(loadedFiles);
  const callGraph = buildCallGraph(loadedFiles);
  const reachability = analyzeReachability(callGraph);

  const allFindings = [];
  const observations = { test: [], build: [], dev: [], generated: [], thirdParty: [] };
  let totalSuppressed = 0;
  let totalExpiredSuppressions = 0;
  const allSuppressedDetails = [];
  let baselineSkipped = 0;
  let crossFileTaintedCount = 0;
  let testFindingsIgnored = 0;
  const languagesSeen = {};

  for (const file of loadedFiles) {
    if (merged.ignoreTests && isTestLikePath(file.relativePath)) {
      continue;
    }

    languagesSeen[file.language] = (languagesSeen[file.language] || 0) + 1;

    const { findings, suppressed, expiredSuppressions, suppressedDetails } = scanSource(file.content, {
      filePath: file.path,
      relativePath: file.relativePath,
      language: file.language,
      rules: activeRules,
      showSecrets: Boolean(merged.showSecrets),
    });

    totalSuppressed += suppressed;
    totalExpiredSuppressions += expiredSuppressions || 0;
    if (suppressedDetails && suppressedDetails.length > 0) {
      allSuppressedDetails.push(...suppressedDetails);
    }

    const fileLinks = sinkLinks.get(path.normalize(file.path)) || [];
    const fileCtx = analyzeFileContext(file.content, file.language);

    for (const f of findings) {
      if (merged.ignoreTests && f.inTestFile) {
        testFindingsIgnored += 1;
        continue;
      }
      if (baselineSet && baselineSet.has(f.fingerprint)) {
        baselineSkipped += 1;
        continue;
      }

      // Apply cross-file taint link if this finding sits inside an exported sink called with untrusted input
      let matchedCrossFileLink = null;
      if (!f.tainted && !f.sanitized && fileLinks.length > 0) {
        const matchLink = fileLinks.find(
          (lnk) => f.line >= lnk.lineStart && f.line <= lnk.lineEnd && (f.line === lnk.sinkLine || f.category === 'injection' || f.category === 'filesystem'),
        );
        if (matchLink) {
          matchedCrossFileLink = matchLink;
          f.tainted = true;
          f.crossFile = true;
          f.taintSource = `${matchLink.callerFile}:${matchLink.callerLine} → ${matchLink.fnName}(${matchLink.param}) (${matchLink.callerSource})`;
          f.taintChain = matchLink.chain;
          f.confidence = 'high';
          crossFileTaintedCount += 1;
        }
      }

      const reachInfo = getReachabilityForFinding(f, reachability);
      f.verification = verifyFinding(f, fileCtx, reachInfo, matchedCrossFileLink);

      const execKind = f.verification?.executionContext?.kind || 'production';
      if (execKind === 'test') observations.test.push(f);
      else if (execKind === 'build') observations.build.push(f);
      else if (execKind === 'dev') observations.dev.push(f);
      else if (execKind === 'generated') observations.generated.push(f);
      else if (execKind === 'third-party') observations.thirdParty.push(f);

      // Retain test/build/generated observations in audit metadata; filter only when caller opts into actionable-only mode
      if (!merged.includeAll && merged.actionableOnly && f.verification?.contextClass === 'INFORMATIONAL') {
        continue;
      }

      allFindings.push(f);
    }
  }

  // Sort by severity descending, then file, then line
  allFindings.sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return a.line - b.line;
  });

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byCategory = {};
  let taintedCount = 0;
  let sanitizedCount = 0;

  for (const f of allFindings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
    if (f.tainted) taintedCount += 1;
    if (f.sanitized) sanitizedCount += 1;
  }

  const { score, grade } = computeScoreAndGrade(bySeverity, loadedFiles.length);
  const durationMs = Date.now() - startedAt;

  const report = {
    tool: 'sinkhound',
    version: VERSION,
    target: resolvedTarget,
    configPath,
    timestamp: new Date().toISOString(),
    durationMs,
    stats: {
      filesScanned: loadedFiles.length,
      filesSkipped: walkResult.skipped,
      rulesExecuted: activeRules.length,
      totalFindings: allFindings.length,
      taintedFindings: taintedCount,
      crossFileTaintedFindings: crossFileTaintedCount,
      sanitizedFindings: sanitizedCount,
      callGraph: callGraph.stats,
      reachability: summarizeReachability(reachability),
      verification: summarizeVerification(allFindings),
      classification: buildClassificationSummary(allFindings),
      observations: {
        test: observations.test.length,
        build: observations.build.length,
        dev: observations.dev.length,
        generated: observations.generated.length,
        thirdParty: observations.thirdParty.length,
      },
      suppressedInline: totalSuppressed,
      expiredSuppressions: totalExpiredSuppressions,
      suppressedDetails: allSuppressedDetails,
      testFindingsIgnored,
      baselineSkipped,
      bySeverity,
      byCategory,
      languages: languagesSeen,
      score,
      grade,
    },
    findings: allFindings,
    observations,
  };

  if (merged.compare) {
    const comparePath = path.resolve(merged.compare);
    if (!fs.existsSync(comparePath)) {
      throw new Error(`Comparison report file not found: ${comparePath}`);
    }
    const previousReport = JSON.parse(fs.readFileSync(comparePath, 'utf8'));
    report.comparison = compareReports(report, previousReport, comparePath);
  }

  return report;
}
