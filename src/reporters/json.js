/**
 * Format scan results as structured JSON.
 * @param {object} report
 */
export function formatJson(report) {
  return JSON.stringify(report, null, 2) + '\n';
}
