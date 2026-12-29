/**
 * Unified evidence-based classifier for Sinkhound v2.0-beta.1.
 *
 * Consolidates rule, taint, call graph, memory-safety, platform, and sandbox
 * evidence while enforcing key security invariants:
 *   1. Confidence is strictly separated from severity (severity is never mutated).
 *   2. No finding is labelled `confirmed` without concrete supporting evidence
 *      (proven taint flow or proven memory-safety hazard on an active invocation).
 *   3. Conflicting and missing evidence are explicitly preserved.
 *   4. Uncertain findings are never silently suppressed.
 */

const VERDICTS = ['confirmed', 'likely', 'needs-review', 'likely-false-positive'];

/**
 * Produce an auditable unified classification record for a finding + verification.
 * @param {object} finding
 * @param {object} verification result of `verifyFinding()`
 */
export function classifyFinding(finding, verification) {
  const ctx = verification?.context || {};
  const taint = verification?.taint || { verdict: 'UNKNOWN', evidence: [], flow: null };
  const memory = verification?.memory || { verdict: 'NEEDS_REVIEW', evidence: [] };
  const reach = verification?.reachability || null;
  const platform = verification?.platform || null;
  const sandbox = verification?.sandbox || null;

  const conflicts = [];
  const missingEvidence = [];
  const rationale = [];

  // Track missing evidence explicitly
  if (!reach) missingEvidence.push('no-call-graph');
  if (!taint.flow?.hasFlow && taint.verdict === 'UNKNOWN') missingEvidence.push('no-taint-source-proven');
  if (memory.copy?.status === 'unknown-capacity') missingEvidence.push('unknown-buffer-capacity');
  if (memory.copy?.status === 'unknown-source-length') missingEvidence.push('unknown-source-length');
  if (reach?.status === 'UNKNOWN') missingEvidence.push('unresolved-dynamic-dispatch');

  // Detect conflicting signals explicitly instead of silently picking one
  const hasStrongTaint = taint.verdict === 'LIKELY_EXPLOITABLE';
  const hasStrongMemory = memory.verdict === 'LIKELY_EXPLOITABLE';
  const isProtected = taint.verdict === 'PROTECTED' || memory.verdict === 'PROTECTED';
  const isPlatformRestricted = platform?.exposure?.status === 'PLATFORM_RESTRICTED';
  const isInSandbox = Boolean(sandbox?.inSandbox);

  if ((hasStrongTaint || hasStrongMemory) && isProtected) {
    conflicts.push('Exploitable indicator conflicts with protection/sanitization evidence.');
  }
  if ((hasStrongTaint || hasStrongMemory) && isPlatformRestricted) {
    conflicts.push(`Exploitable indicator is platform-restricted (${platform.exposure.detail}).`);
  }
  if (hasStrongMemory && isInSandbox) {
    conflicts.push('Memory hazard occurs inside a sandbox boundary; escape is not proven.');
  }
  if (taint.flow?.sanitizer?.status === 'unverified-name-only') {
    conflicts.push(`Unverified sanitizer name "${taint.flow.sanitizer.name}()" is not trusted as protection.`);
  }

  // Strict verdict decision tree (severity is NEVER modified)
  let verdict = 'needs-review';
  let verificationStatus = 'pending-review';
  let confidenceScore = verification?.score ?? 50;

  if (!ctx.isInvocation || ctx.unreachable) {
    verdict = 'likely-false-positive';
    verificationStatus = 'likely-fp';
    confidenceScore = Math.min(confidenceScore, 25);
    rationale.push(
      !ctx.isInvocation
        ? 'Finding is in a non-invocation context (metadata/declaration).'
        : 'Finding is inside dead or unreachable code.',
    );
  } else if (isProtected && !hasStrongTaint && !hasStrongMemory) {
    verdict = 'likely-false-positive';
    verificationStatus = 'protected';
    confidenceScore = Math.min(confidenceScore, 30);
    rationale.push('Verified sanitization, parameterization, or bounded copy protects this operation.');
  } else if ((hasStrongTaint || hasStrongMemory) && conflicts.length === 0) {
    verdict = 'confirmed';
    verificationStatus = 'verified';
    confidenceScore = Math.max(confidenceScore, 80);
    if (hasStrongTaint) rationale.push('Concrete untrusted source-to-sink taint flow proven.');
    if (hasStrongMemory) rationale.push('Concrete memory-safety hazard proven (overflow, under-allocation, or lifetime error).');
  } else if ((hasStrongTaint || hasStrongMemory) && conflicts.length > 0) {
    verdict = 'likely';
    verificationStatus = 'verified-with-conflicts';
    confidenceScore = Math.max(55, Math.min(confidenceScore, 74));
    rationale.push('Strong hazard evidence exists, but conflicting signals require manual review.');
  } else if (reach?.status === 'UNREACHABLE' && !taint.flow?.hasFlow) {
    verdict = 'likely-false-positive';
    verificationStatus = 'unreachable';
    confidenceScore = Math.min(confidenceScore, 25);
    rationale.push('Conservatively proven unreachable with no taint flow.');
  } else {
    verdict = 'needs-review';
    verificationStatus = reach?.status === 'UNKNOWN' || taint.verdict === 'UNKNOWN'
      ? 'uncertain'
      : 'pending-review';
    // Never boost to confirmed from rule confidence or reachability alone
    confidenceScore = Math.min(confidenceScore, 69);
    rationale.push('Insufficient proof to auto-confirm; kept visible for manual review (never silently suppressed).');
  }

  const confidenceLabel = confidenceScore >= 75 ? 'high' : confidenceScore >= 45 ? 'medium' : 'low';

  return {
    verdict,
    verificationStatus,
    severity: finding.severity, // Strictly preserved from original rule
    confidence: {
      score: Math.max(0, Math.min(100, Math.round(confidenceScore))),
      label: confidenceLabel,
    },
    conflicts,
    missingEvidence,
    rationale,
    traceability: {
      ruleId: finding.ruleId,
      location: `${finding.file}:${finding.line}:${finding.column || 1}`,
      taintPath: taint.flow?.summaryPath || null,
      callPath: reach?.callPath || [],
      platform: platform?.exposure?.status || 'UNKNOWN',
      sandbox: sandbox?.impact || 'UNCONTAINED',
    },
    originalFinding: {
      ruleId: finding.ruleId,
      severity: finding.severity,
      confidence: finding.confidence,
      file: finding.file,
      line: finding.line,
    },
    suppressed: false, // Uncertain findings are never silently suppressed
  };
}

/**
 * Group findings by verdict, severity, and verification status.
 * @param {object[]} findings
 */
export function groupFindings(findings) {
  const byVerdict = Object.fromEntries(VERDICTS.map((v) => [v, []]));
  const bySeverity = { critical: [], high: [], medium: [], low: [], info: [] };
  const byVerificationStatus = {};

  for (const f of findings) {
    const cls = f.verification?.classification;
    const verdict = cls?.verdict || f.verification?.verdict || 'needs-review';
    if (!byVerdict[verdict]) byVerdict[verdict] = [];
    byVerdict[verdict].push(f);

    const sev = f.severity || 'info';
    if (!bySeverity[sev]) bySeverity[sev] = [];
    bySeverity[sev].push(f);

    const status = cls?.verificationStatus || 'pending-review';
    if (!byVerificationStatus[status]) byVerificationStatus[status] = [];
    byVerificationStatus[status].push(f);
  }

  return { byVerdict, bySeverity, byVerificationStatus };
}

/**
 * Produce a compact classification count summary for report stats.
 * @param {object[]} findings
 */
export function buildClassificationSummary(findings) {
  const grouped = groupFindings(findings);
  return {
    byVerdict: Object.fromEntries(
      Object.entries(grouped.byVerdict).map(([k, list]) => [k, list.length]),
    ),
    byVerificationStatus: Object.fromEntries(
      Object.entries(grouped.byVerificationStatus).map(([k, list]) => [k, list.length]),
    ),
    withConflicts: findings.filter((f) => (f.verification?.classification?.conflicts?.length || 0) > 0).length,
    withMissingEvidence: findings.filter((f) => (f.verification?.classification?.missingEvidence?.length || 0) > 0).length,
  };
}

/**
 * Verify core v2.0 classification invariants across all findings.
 * @param {object[]} findings
 * @returns {{ ok: boolean, violations: string[] }}
 */
export function validateClassificationInvariants(findings) {
  const violations = [];
  for (const f of findings) {
    const cls = f.verification?.classification;
    if (!cls) continue;
    if (cls.severity !== f.severity) {
      violations.push(`${f.ruleId}@${f.file}:${f.line}: severity mutated (${f.severity} -> ${cls.severity})`);
    }
    if (cls.verdict === 'confirmed') {
      const taintOk = f.verification?.taint?.verdict === 'LIKELY_EXPLOITABLE';
      const memOk = f.verification?.memory?.verdict === 'LIKELY_EXPLOITABLE';
      if (!taintOk && !memOk) {
        violations.push(`${f.ruleId}@${f.file}:${f.line}: confirmed without taint or memory proof`);
      }
    }
    if (cls.verificationStatus === 'uncertain' && cls.suppressed) {
      violations.push(`${f.ruleId}@${f.file}:${f.line}: uncertain finding silently suppressed`);
    }
  }
  return { ok: violations.length === 0, violations };
}
