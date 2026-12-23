export { scan, scanSource, loadBaseline, writeBaseline } from './scanner.js';
export { walkTarget, detectLanguage } from './walker.js';
export {
  RULES,
  RULE_MAP,
  CATEGORIES,
  SEVERITY_RANK,
  getRules,
  getRuleById,
} from './rules/index.js';
export {
  FORMATS,
  formatReport,
  formatPretty,
  formatJson,
  formatSarif,
  formatHtml,
  formatMarkdown,
  formatCompact,
} from './reporters/index.js';
export { shannonEntropy, isPlaceholderSecret, looksLikeRealSecret, maskSecret } from './entropy.js';
export { loadConfig, createStarterConfig, DEFAULT_CONFIG } from './config.js';
export const VERSION = '1.0.0';
