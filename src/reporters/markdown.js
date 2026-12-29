/**
 * Format scan results as GitHub-flavored Markdown (great for PR comments).
 * @param {object} report
 */
export function formatMarkdown(report) {
  const {
    bySeverity,
    score,
    grade,
    filesScanned,
    rulesExecuted,
    totalFindings,
    sanitizedFindings = 0,
    suppressedInline = 0,
    suppressedDetails = [],
  } = report.stats;
  const lines = [];

  lines.push(`## Sinkhound Security Report`);
  lines.push('');
  lines.push(`**Score:** \`${score}/100\` (**Grade ${grade}**) · **Files:** ${filesScanned} · **Rules:** ${rulesExecuted} · **Findings:** ${totalFindings} · **Sanitized:** ${sanitizedFindings} · **Suppressed:** ${suppressedInline}`);
  lines.push('');

  if (report.comparison) {
    const c = report.comparison;
    lines.push(`**Comparison:** \`+${c.newCount}\` new · \`-${c.fixedCount}\` fixed · \`${c.unchangedCount}\` unchanged`);
    lines.push('');
  }

  lines.push('| Critical | High | Medium | Low | Info |');
  lines.push('| :---: | :---: | :---: | :---: | :---: |');
  lines.push(`| ${bySeverity.critical} | ${bySeverity.high} | ${bySeverity.medium} | ${bySeverity.low} | ${bySeverity.info} |`);
  lines.push('');

  if (report.stats.classification?.byVerdict) {
    const bv = report.stats.classification.byVerdict;
    lines.push('### Verification Summary');
    lines.push('');
    lines.push('| Confirmed | Likely | Needs Review | Likely False Positive |');
    lines.push('| :---: | :---: | :---: | :---: |');
    lines.push(`| ${bv.confirmed || 0} | ${bv.likely || 0} | ${bv['needs-review'] || 0} | ${bv['likely-false-positive'] || 0} |`);
    lines.push('');
  }

  if (report.findings.length === 0) {
    lines.push('✅ No vulnerabilities detected.');
    lines.push('');
  } else {
    lines.push('### Findings');
    lines.push('');
    lines.push('| Severity | Verdict | Rule | Location | Issue |');
    lines.push('| :--- | :--- | :--- | :--- | :--- |');

    for (const f of report.findings) {
      const issue = f.message.replace(/\|/g, '\\|');
      const badges = [];
      if (f.crossFile) badges.push('🔗 cross-file');
      else if (f.tainted) badges.push('⚡ tainted');
      if (f.sanitized && f.sanitizer) badges.push(`🛡️ ${f.sanitizer}`);
      const badgeStr = badges.length > 0 ? ` (${badges.join(', ')})` : '';
      const cls = f.verification?.classification;
      const verdictStr = cls
        ? `\`${cls.verdict}\` (${cls.confidence.label})`
        : `\`${f.verification?.verdict || 'needs-review'}\``;
      const conflictStr = cls?.conflicts?.length > 0 ? ' ⚠️' : '';
      lines.push(`| **${f.severity.toUpperCase()}**${badgeStr} | ${verdictStr}${conflictStr} | \`${f.ruleId}\` (${f.cwe}) | \`${f.file}:${f.line}:${f.column}\` | ${issue} |`);
    }
    lines.push('');
  }

  if (suppressedDetails.length > 0) {
    lines.push('### Suppression Audit');
    lines.push('');
    lines.push('| Rule | Location | Reason |');
    lines.push('| :--- | :--- | :--- |');
    for (const s of suppressedDetails) {
      lines.push(`| \`${s.ruleId}\` | \`${s.file}:${s.line}\` | ${s.reason} |`);
    }
    lines.push('');
  }

  return lines.join('\n');
}
