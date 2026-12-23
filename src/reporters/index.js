import { formatPretty } from './pretty.js';
import { formatJson } from './json.js';
import { formatSarif } from './sarif.js';
import { formatHtml } from './html.js';
import { formatMarkdown } from './markdown.js';
import { formatCompact } from './compact.js';

export const FORMATS = ['pretty', 'json', 'sarif', 'html', 'markdown', 'compact'];

/**
 * Format a Sinkhound report in any supported output format.
 * @param {object} report
 * @param {string} [format='pretty']
 * @param {object} [options]
 */
export function formatReport(report, format = 'pretty', options = {}) {
  const key = String(format || 'pretty').toLowerCase();
  switch (key) {
    case 'pretty':
      return formatPretty(report, options);
    case 'json':
      return formatJson(report);
    case 'sarif':
      return formatSarif(report);
    case 'html':
      return formatHtml(report);
    case 'markdown':
    case 'md':
      return formatMarkdown(report);
    case 'compact':
      return formatCompact(report);
    default:
      throw new Error(`Unsupported report format "${format}". Available: ${FORMATS.join(', ')}`);
  }
}

export { formatPretty, formatJson, formatSarif, formatHtml, formatMarkdown, formatCompact };
