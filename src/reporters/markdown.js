/**
 * Format scan results as GitHub-flavored Markdown (great for PR comments).
 * @param {object} report
 */
export function formatMarkdown(report) {
  const { bySeverity, score, grade, filesScanned, rulesExecuted, totalFindings } = report.stats;
  const lines = [];

  lines.push(`## Sinkhound Security Report`);
  lines.push('');
  lines.push(`**Score:** \`${score}/100\` (**Grade ${grade}**) · **Files:** ${filesScanned} · **Rules:** ${rulesExecuted} · **Findings:** ${totalFindings}`);
  lines.push('');
  lines.push('| Critical | High | Medium | Low | Info |');
  lines.push('| :---: | :---: | :---: | :---: | :---: |');
  lines.push(`| ${bySeverity.critical} | ${bySeverity.high} | ${bySeverity.medium} | ${bySeverity.low} | ${bySeverity.info} |`);
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('✅ No vulnerabilities detected.');
    lines.push('');
    return lines.join('\n');
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Location | Issue |');
  lines.push('| :--- | :--- | :--- | :--- |');

  for (const f of report.findings) {
    const issue = f.message.replace(/\|/g, '\\|');
    const taintNote = f.tainted ? ' ⚡' : '';
    lines.push(`| **${f.severity.toUpperCase()}**${taintNote} | \`${f.ruleId}\` (${f.cwe}) | \`${f.file}:${f.line}:${f.column}\` | ${issue} |`);
  }

  lines.push('');
  return lines.join('\n');
}
