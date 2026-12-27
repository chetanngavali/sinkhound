import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { walkTarget, detectLanguage } from './walker.js';
import {
  analyzeFileContext,
  detectSanitizer,
  findTaintedReference,
  hasDirectTaintSource,
  isTestLikePath,
} from './analyzer.js';
import { isPositionInString } from './syntax.js';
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

function isRuleIgnoredOnLine(inlineIgnores, lineNum, ruleId) {
  const ignored = inlineIgnores.get(lineNum);
  if (!ignored) return false;
  return ignored.has('*') || ignored.has(ruleId);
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

      if (isRuleIgnoredOnLine(ctx.inlineIgnores, start.line, rule.id)) {
        suppressed += 1;
        suppressedDetails.push({
          ruleId: rule.id,
          file: relativePath,
          line: start.line,
          reason: 'inline-ignore',
        });
        continue;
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
          const taintRef = findTaintedReference(codeLine, ctx.taintedVars);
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

      findings.push({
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
        fingerprint: computeFingerprint(rule.id, relativePath, lineText),
        contextBefore: shouldMask ? [] : contextBefore,
        contextAfter: shouldMask ? [] : contextAfter,
      });
    }
  }

  return { findings, suppressed, suppressedDetails };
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

  const baselineSet = merged.baseline ? loadBaseline(merged.baseline) : null;

  const allFindings = [];
  let totalSuppressed = 0;
  const allSuppressedDetails = [];
  let baselineSkipped = 0;
  const languagesSeen = {};

  for (const file of walkResult.files) {
    let content;
    try {
      content = fs.readFileSync(file.path, 'utf8');
    } catch {
      continue;
    }

    languagesSeen[file.language] = (languagesSeen[file.language] || 0) + 1;

    const { findings, suppressed, suppressedDetails } = scanSource(content, {
      filePath: file.path,
      relativePath: file.relativePath,
      language: file.language,
      rules: activeRules,
      showSecrets: Boolean(merged.showSecrets),
    });

    totalSuppressed += suppressed;
    if (suppressedDetails && suppressedDetails.length > 0) {
      allSuppressedDetails.push(...suppressedDetails);
    }

    for (const f of findings) {
      if (baselineSet && baselineSet.has(f.fingerprint)) {
        baselineSkipped += 1;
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

  const { score, grade } = computeScoreAndGrade(bySeverity, walkResult.files.length);
  const durationMs = Date.now() - startedAt;

  return {
    tool: 'sinkhound',
    version: VERSION,
    target: resolvedTarget,
    configPath,
    timestamp: new Date().toISOString(),
    durationMs,
    stats: {
      filesScanned: walkResult.files.length,
      filesSkipped: walkResult.skipped,
      rulesExecuted: activeRules.length,
      totalFindings: allFindings.length,
      taintedFindings: taintedCount,
      sanitizedFindings: sanitizedCount,
      suppressedInline: totalSuppressed,
      suppressedDetails: allSuppressedDetails,
      baselineSkipped,
      bySeverity,
      byCategory,
      languages: languagesSeen,
      score,
      grade,
    },
    findings: allFindings,
  };
}
