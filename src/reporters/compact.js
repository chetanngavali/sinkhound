/**
 * Format scan results as concise one-line-per-finding output.
 * @param {object} report
 */
export function formatCompact(report) {
  if (report.findings.length === 0) {
    return `sinkhound: 0 findings (${report.stats.filesScanned} files scanned, score ${report.stats.score}/100 ${report.stats.grade})\n`;
  }
  const lines = report.findings.map((f) =>
    `${f.file}:${f.line}:${f.column}: [${f.severity.toUpperCase()}] ${f.ruleId} (${f.cwe}) ${f.title} - ${f.message}`,
  );
  lines.push(
    `\nsinkhound: ${report.stats.totalFindings} finding(s) (${report.stats.filesScanned} files scanned, score ${report.stats.score}/100 ${report.stats.grade})`,
  );
  return lines.join('\n') + '\n';
}
