/**
 * Zero-dependency evidence-based verification engine for Sinkhound v2.0.
 *
 * Evaluates each finding against contextual, invocation, reachability,
 * data-flow, sanitizer, and platform-guard signals to produce an auditable
 * classification (`confirmed` | `likely` | `needs-review` | `likely-false-positive`)
 * with supporting evidence and a human-readable explanation.
 */

import { buildTaintFlow } from './taint/flow.js';
import { verifyTaintFlow } from './taint/verification.js';
import { verifyMemorySafety } from './memory/verification.js';
import {
  analyzePlatformContext,
  evaluatePlatformExposure,
  analyzeSandboxBoundaries,
} from './platform.js';
import { classifyFinding } from './classifier.js';
import {
  classifyExecutionContext,
  extractSinkArgument,
  classifyInputProvenance,
} from './context.js';

const FN_DECL_PATTERNS = [
  /^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([a-zA-Z_$][\w$]*)\s*\(/,
  /^\s*(?:export\s+)?(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[a-zA-Z_$][\w$]*)\s*=>/,
  /^\s*def\s+([a-zA-Z_]\w*)\s*\(/,
  /^\s*func\s+(?:\([^)]+\)\s*)?([a-zA-Z_]\w*)\s*\(/,
  /^\s*(?:public|private|protected|static|\s)*function\s+([a-zA-Z_]\w*)\s*\(/,
  /^\s*fn\s+([a-zA-Z_]\w*)\s*\(/,
];

const UNREACHABLE_BRANCH_PATTERNS = [
  /\bif\s*\(\s*(?:false|0|null|undefined|None|False)\s*\)/,
  /\bwhile\s*\(\s*(?:false|0|False)\s*\)/,
  /^\s*#\s*if\s+0\b/,
];

const TERMINATOR_RE = /^\s*(?:return\b|throw\b|break\b|continue\b|sys\.exit\s*\(|process\.exit\s*\(|os\.Exit\s*\()/;

const PLATFORM_GUARD_PATTERNS = {
  c: [/^\s*#\s*(?:ifdef|ifndef|if)\s+(.+)/],
  cpp: [/^\s*#\s*(?:ifdef|ifndef|if)\s+(.+)/],
  javascript: [/\bprocess\.platform\s*===?\s*['"]([^'"]+)['"]/],
  typescript: [/\bprocess\.platform\s*===?\s*['"]([^'"]+)['"]/],
  python: [/\b(?:sys\.platform|os\.name)\s*==\s*['"]([^'"]+)['"]/],
  go: [/^\s*\/\/\s*go:build\s+(.+)/],
  rust: [/^\s*#\[cfg\(([^)]+)\)\]/],
};

/**
 * Extract surrounding source context and enclosing function name for a finding.
 * @param {string[]} codeLines
 * @param {string[]} rawLines
 * @param {number} line 1-indexed line number
 * @param {number} [radius=3]
 */
export function extractFindingContext(codeLines, rawLines, line, radius = 3) {
  const idx = Math.max(0, line - 1);
  const start = Math.max(0, idx - radius);
  const end = Math.min(rawLines.length - 1, idx + radius);
  const windowLines = [];

  for (let i = start; i <= end; i += 1) {
    windowLines.push({ line: i + 1, text: rawLines[i] ?? '' });
  }

  let enclosingFunction = null;
  let isExported = false;
  const searchFloor = Math.max(0, idx - 80);
  for (let i = idx; i >= searchFloor; i -= 1) {
    const candidate = codeLines[i] ?? '';
    for (const pattern of FN_DECL_PATTERNS) {
      const m = pattern.exec(candidate);
      if (m && m[1]) {
        enclosingFunction = m[1];
        isExported = /^\s*export\b/.test(candidate);
        break;
      }
    }
    if (enclosingFunction) break;
  }

  return {
    codeLine: codeLines[idx] ?? '',
    rawLine: rawLines[idx] ?? '',
    enclosingFunction,
    isExported,
    windowLines,
  };
}

/**
 * Heuristic check for whether the matched line represents an actual call/operation
 * rather than a passive declaration, title, or rule/example metadata string.
 * @param {string} codeLine
 * @param {string} matchText
 * @returns {{ isInvocation: boolean, kind: string }}
 */
export function detectFunctionInvocation(codeLine, matchText) {
  const trimmed = String(codeLine || '').trim();
  if (!trimmed) return { isInvocation: false, kind: 'empty' };

  // Object metadata fields like `bad: '...'`, `good: '...'`, `title: '...'`, `message: '...'`
  if (/^\s*(?:bad|good|title|message|remediation|pattern|description)\s*:\s*/.test(trimmed)) {
    return { isInvocation: false, kind: 'metadata-property' };
  }

  // Function call syntax present in match or immediately around it
  if (/[a-zA-Z_$][\w$.]*\s*\(/.test(matchText) || /[a-zA-Z_$][\w$.]*\s*\(/.test(trimmed)) {
    return { isInvocation: true, kind: 'call-site' };
  }

  // Assignment / config property (e.g., rejectUnauthorized: false, privileged: true)
  if (/[:=]/.test(trimmed)) {
    return { isInvocation: true, kind: 'configuration-or-assignment' };
  }

  return { isInvocation: true, kind: 'expression' };
}

/**
 * Detect basic dead-code / unreachable-code indicators around a finding line.
 * @param {string[]} codeLines
 * @param {string[]} rawLines
 * @param {number} line 1-indexed line number
 * @returns {{ unreachable: boolean, reason: string | null }}
 */
export function detectDeadOrUnreachableCode(codeLines, rawLines, line) {
  const idx = Math.max(0, line - 1);

  // Check immediately preceding non-empty code line for unconditional terminator
  for (let i = idx - 1; i >= Math.max(0, idx - 3); i -= 1) {
    const prev = (codeLines[i] ?? '').trim();
    if (!prev) continue;
    // Stop at closing braces / block boundaries / case labels
    if (prev === '}' || prev.endsWith('{') || prev.startsWith('case ') || prev === 'default:') {
      break;
    }
    if (TERMINATOR_RE.test(prev)) {
      return { unreachable: true, reason: `follows terminating statement on line ${i + 1}` };
    }
    break;
  }

  // Check enclosing lines for `if (false)`, `while (false)`, or `#if 0`
  const lookback = Math.max(0, idx - 12);
  for (let i = idx; i >= lookback; i -= 1) {
    const raw = rawLines[i] ?? '';
    const code = codeLines[i] ?? '';
    for (const pattern of UNREACHABLE_BRANCH_PATTERNS) {
      if (pattern.test(code) || pattern.test(raw)) {
        return { unreachable: true, reason: `inside disabled branch (${raw.trim().slice(0, 48)})` };
      }
    }
    if (/^\s*#\s*endif\b/.test(raw) && i < idx) {
      break;
    }
  }

  return { unreachable: false, reason: null };
}

/**
 * Detect platform or conditional compilation guards above the finding line.
 * @param {string[]} rawLines
 * @param {number} line 1-indexed line number
 * @param {string} language
 * @returns {string | null}
 */
export function detectPlatformGuards(rawLines, line, language) {
  const patterns = PLATFORM_GUARD_PATTERNS[language];
  if (!patterns || patterns.length === 0) return null;

  const idx = Math.max(0, line - 1);
  const lookback = Math.max(0, idx - 20);
  for (let i = idx; i >= lookback; i -= 1) {
    const text = rawLines[i] ?? '';
    for (const pattern of patterns) {
      const m = pattern.exec(text);
      if (m) {
        return `${text.trim().slice(0, 64)} (line ${i + 1})`;
      }
    }
  }
  return null;
}

function classifyScore(score) {
  if (score >= 75) return 'confirmed';
  if (score >= 55) return 'likely';
  if (score >= 30) return 'needs-review';
  return 'likely-false-positive';
}

/**
 * Produce an evidence-based verification record for a single finding.
 * @param {object} finding
 * @param {object} fileContext result of `analyzeFileContext(content, language)`
 * @param {object | null} [reachabilityInfo=null] result of `getReachabilityForFinding()`
 * @param {object | null} [crossFileLink=null] link from `buildCrossFileTaint()`
 */
export function verifyFinding(finding, fileContext, reachabilityInfo = null, crossFileLink = null) {
  const codeLines = fileContext?.codeLines || [];
  const rawLines = fileContext?.rawLines || [];
  const ctx = extractFindingContext(codeLines, rawLines, finding.line);
  const inv = detectFunctionInvocation(ctx.codeLine, finding.match || '');
  const dead = detectDeadOrUnreachableCode(codeLines, rawLines, finding.line);
  const platformGuard = detectPlatformGuards(rawLines, finding.line, finding.language);

  const evidence = [];
  let score = finding.confidence === 'high' ? 60 : finding.confidence === 'medium' ? 45 : 30;
  evidence.push({
    signal: 'base-rule-confidence',
    impact: score,
    detail: `Base rule confidence is "${finding.confidence || 'medium'}" (${finding.severity}).`,
  });

  if (finding.tainted) {
    const detail = finding.taintSource
      ? `Untrusted data flow linked: ${finding.taintSource}.`
      : 'Untrusted data flow detected into sink.';
    score += 25;
    evidence.push({ signal: 'taint-flow', impact: 25, detail });
  }

  if (finding.crossFile) {
    score += 15;
    evidence.push({
      signal: 'cross-file-caller',
      impact: 15,
      detail: 'Tainted caller traced across file boundary into exported sink.',
    });
  }

  if (finding.sanitized) {
    score -= 30;
    evidence.push({
      signal: 'sanitizer-detected',
      impact: -30,
      detail: `Recognized sanitizer "${finding.sanitizer || 'unknown'}" mitigates data flow.`,
    });
  }

  if (!inv.isInvocation) {
    score -= 25;
    evidence.push({
      signal: 'non-invocation-context',
      impact: -25,
      detail: `Match appears in ${inv.kind} context rather than an active sink invocation.`,
    });
  }

  if (dead.unreachable) {
    score -= 25;
    evidence.push({
      signal: 'unreachable-code',
      impact: -25,
      detail: `Potential unreachable/dead code: ${dead.reason}.`,
    });
  }

  if (finding.inTestFile) {
    score -= 25;
    evidence.push({
      signal: 'test-file-context',
      impact: -25,
      detail: 'Finding is located inside a test/spec file or directory.',
    });
  }

  if (finding.expiredSuppression) {
    score += 15;
    evidence.push({
      signal: 'expired-suppression',
      impact: 15,
      detail: `Previous inline suppression expired on ${finding.suppressionExpires || 'unknown date'}.`,
    });
  }

  if (platformGuard) {
    evidence.push({
      signal: 'platform-guard',
      impact: 0,
      detail: `Guarded by conditional/platform check: ${platformGuard}.`,
    });
  }

  let reachability = null;
  if (reachabilityInfo) {
    reachability = {
      status: reachabilityInfo.status,
      callers: reachabilityInfo.callers,
      crossFileCallers: reachabilityInfo.crossFileCallers,
      crossFile: reachabilityInfo.crossFile,
      callPath: reachabilityInfo.callPath,
      uncertaintyReasons: reachabilityInfo.uncertaintyReasons,
      reason: reachabilityInfo.reason,
    };

    if (reachabilityInfo.status === 'REACHABLE') {
      // Reachability establishes a call path, NOT automatic exploitability
      evidence.push({
        signal: 'reachable-call-path',
        impact: 0,
        detail: `${reachabilityInfo.reason} (Reachability does not prove attacker control.)`,
      });
    } else if (reachabilityInfo.status === 'UNKNOWN') {
      evidence.push({
        signal: 'reachability-unknown',
        impact: 0,
        detail: reachabilityInfo.reason,
      });
    } else if (reachabilityInfo.status === 'UNREACHABLE') {
      score -= 20;
      evidence.push({
        signal: 'reachability-unreachable',
        impact: -20,
        detail: reachabilityInfo.reason,
      });
    }
  }

  const boundedScore = Math.max(0, Math.min(100, Math.round(score)));
  const verdict = classifyScore(boundedScore);

  const parts = [`Classified as ${verdict} (evidence score ${boundedScore}/100).`];
  if (finding.crossFile) parts.push('Cross-file untrusted caller confirmed.');
  else if (finding.tainted) parts.push('Source-to-sink taint flow detected.');
  if (finding.sanitized) parts.push(`Mitigated by sanitizer (${finding.sanitizer}).`);
  if (!inv.isInvocation) parts.push(`Located in ${inv.kind} context.`);
  if (dead.unreachable) parts.push(`May be unreachable (${dead.reason}).`);
  if (finding.inTestFile) parts.push('Located in a test file.');
  if (platformGuard) parts.push(`Platform/compile guard: ${platformGuard}.`);
  if (reachabilityInfo) {
    parts.push(`Reachability: ${reachabilityInfo.status} (callers: ${reachabilityInfo.callers}).`);
  }

  const taintFlow = buildTaintFlow(finding, fileContext, crossFileLink);
  const taintVerdict = verifyTaintFlow(taintFlow, {
    isInvocation: inv.isInvocation,
    unreachable: dead.unreachable,
    reachabilityStatus: reachabilityInfo?.status || null,
    platformGuard,
  });

  if (taintVerdict.verdict === 'LIKELY_EXPLOITABLE') {
    evidence.push({
      signal: 'taint-verification',
      impact: 0,
      detail: `Taint verification: LIKELY_EXPLOITABLE (${taintFlow.summaryPath}).`,
    });
  } else if (taintVerdict.verdict === 'PROTECTED') {
    evidence.push({
      signal: 'taint-verification',
      impact: 0,
      detail: `Taint verification: PROTECTED (${taintVerdict.evidence[0]}).`,
    });
  }

  const memory = verifyMemorySafety(finding, fileContext, {
    isInvocation: inv.isInvocation,
    unreachable: dead.unreachable,
  });

  const platformCtx = analyzePlatformContext(rawLines, finding.line);
  const platformExposure = evaluatePlatformExposure(platformCtx, finding.targetPlatform || null);
  const sandbox = analyzeSandboxBoundaries(codeLines, finding.line);

  if (memory.verdict === 'LIKELY_EXPLOITABLE' && ['c', 'cpp', 'rust'].includes(finding.language)) {
    evidence.push({
      signal: 'memory-safety',
      impact: 0,
      detail: `Memory-safety: ${memory.verdict} (${memory.evidence[0]}).`,
    });
  }
  if (sandbox.inSandbox) {
    evidence.push({
      signal: 'sandbox-boundary',
      impact: 0,
      detail: sandbox.detail,
    });
  }

  const unified = {
    rule: {
      ruleId: finding.ruleId,
      title: finding.title,
      severity: finding.severity,
      cwe: finding.cwe,
      owasp: finding.owasp,
    },
    taint: {
      verdict: taintVerdict.verdict,
      summaryPath: taintFlow.summaryPath,
      crossFile: taintFlow.crossFile,
      evidence: taintVerdict.evidence,
    },
    callGraph: reachability,
    memory,
    platform: {
      ...platformCtx,
      exposure: platformExposure,
    },
    sandbox,
    assessment: {
      verdict,
      score: boundedScore,
      explanation: parts.join(' '),
    },
  };

  const result = {
    verdict,
    score: boundedScore,
    evidence,
    explanation: parts.join(' '),
    taint: {
      verdict: taintVerdict.verdict,
      evidence: taintVerdict.evidence,
      flow: taintFlow,
    },
    memory,
    platform: {
      ...platformCtx,
      exposure: platformExposure,
    },
    sandbox,
    unified,
    ...(reachability ? { reachability } : {}),
    context: {
      enclosingFunction: ctx.enclosingFunction,
      isExported: ctx.isExported,
      isInvocation: inv.isInvocation,
      invocationKind: inv.kind,
      unreachable: dead.unreachable,
      platformGuard,
    },
  };

  result.classification = classifyFinding(finding, result);
  // Keep top-level verdict aligned with strict invariant-enforced classification
  result.verdict = result.classification.verdict;
  result.unified.assessment.verdict = result.classification.verdict;

  // v2.2.0: Execution-context & input provenance enrichment (additive, backward-compatible)
  const execCtx = classifyExecutionContext(finding.file || '', (rawLines || []).join('\n'));
  const sinkArg = extractSinkArgument(ctx.codeLine);
  const provenance = classifyInputProvenance(sinkArg, {
    tainted: Boolean(finding.tainted || taintFlow.hasFlow),
    sanitized: Boolean(finding.sanitized),
    sanitizer: finding.sanitizer || null,
    taintSource: finding.taintSource || taintFlow.source?.expr || null,
  });

  // Map v2.2.0 context-aware class without breaking legacy `verdict`
  let contextClass = 'NEEDS_REVIEW';
  let contextReason = 'Requires manual verification.';
  if (provenance.kind === 'CONSTANT' && ['INJ-005', 'INJ-006', 'INJ-008', 'INJ-009'].includes(finding.ruleId)) {
    contextClass = 'LIKELY_FALSE_POSITIVE';
    contextReason = `Constant literal input passed to ${finding.ruleId}; no dynamic or untrusted input.`;
  } else if (execCtx.kind === 'test' && provenance.kind !== 'UNTRUSTED') {
    contextClass = 'INFORMATIONAL';
    contextReason = `Test-context code (${execCtx.signals.join(', ')}) without untrusted input source.`;
  } else if (execCtx.kind === 'test' && provenance.kind === 'UNTRUSTED') {
    contextClass = 'NEEDS_REVIEW';
    contextReason = `Test-context code (${execCtx.signals.join(', ')}) referencing untrusted input; review trust boundary.`;
  } else if (execCtx.kind === 'build') {
    contextClass = provenance.kind === 'UNTRUSTED' ? 'HIGH_CONFIDENCE' : 'NEEDS_REVIEW';
    contextReason = provenance.kind === 'UNTRUSTED'
      ? 'Build-time script receives untrusted input; potential build-system code execution risk.'
      : 'Build-time script/generator; verify configuration source trust.';
  } else if (result.classification.verdict === 'confirmed' && provenance.kind === 'UNTRUSTED') {
    contextClass = 'CONFIRMED';
    contextReason = 'Concrete untrusted source-to-sink evidence in non-test context.';
  } else if (result.classification.verdict === 'confirmed') {
    contextClass = 'HIGH_CONFIDENCE';
    contextReason = 'Concrete hazard evidence present; confirm attacker reachability.';
  } else if (result.classification.verdict === 'likely') {
    contextClass = 'HIGH_CONFIDENCE';
    contextReason = 'Strong hazard evidence with contextual conflicts; review before confirming.';
  } else if (result.classification.verdict === 'likely-false-positive') {
    contextClass = 'LIKELY_FALSE_POSITIVE';
    contextReason = result.classification.rationale[0] || 'Evidence indicates likely false positive.';
  } else {
    contextClass = 'NEEDS_REVIEW';
    contextReason = provenance.detail;
  }

  result.executionContext = execCtx;
  result.provenance = provenance;
  result.contextClass = contextClass;
  result.contextReason = contextReason;
  result.unified.executionContext = execCtx;
  result.unified.provenance = provenance;
  result.unified.contextClass = contextClass;

  return result;
}

/**
 * Format a unified 7-section verification report for a single finding.
 * @param {object} verification result of `verifyFinding()`
 */
export function formatUnifiedVerification(verification) {
  const u = verification?.unified;
  if (!u) return '';
  return [
    `SINKHOUND — UNIFIED VERIFICATION`,
    `1. RULE:       ${u.rule.ruleId} (${u.rule.severity?.toUpperCase() || ''}) — ${u.rule.title || ''}`,
    `2. TAINT:      ${u.taint.verdict} (${u.taint.summaryPath})`,
    `3. CALL GRAPH: ${u.callGraph ? `${u.callGraph.status} (callers: ${u.callGraph.callers})` : 'NOT_INDEXED'}`,
    `4. MEMORY:     ${u.memory.verdict} — ${u.memory.evidence[0] || ''}`,
    `5. PLATFORM:   ${u.platform.exposure.status} — ${u.platform.exposure.detail}`,
    `6. SANDBOX:    ${u.sandbox.impact} — ${u.sandbox.detail}`,
    `7. ASSESSMENT: ${u.assessment.verdict.toUpperCase()} (${u.assessment.score}/100) — ${u.assessment.explanation}`,
  ].join('\n');
}

/**
 * Aggregate verification verdicts across all findings in a scan report.
 * @param {object[]} findings
 */
export function summarizeVerification(findings) {
  const summary = {
    confirmed: 0,
    likely: 0,
    needsReview: 0,
    likelyFalsePositive: 0,
  };
  for (const f of findings) {
    const verdict = f.verification?.verdict;
    if (verdict === 'confirmed') summary.confirmed += 1;
    else if (verdict === 'likely') summary.likely += 1;
    else if (verdict === 'needs-review') summary.needsReview += 1;
    else if (verdict === 'likely-false-positive') summary.likelyFalsePositive += 1;
  }
  return summary;
}
