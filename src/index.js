export {
  scan,
  scanSource,
  loadBaseline,
  writeBaseline,
  compareReports,
  getChangedFiles,
  VERSION,
} from './scanner.js';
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
export {
  verifyFinding,
  summarizeVerification,
  extractFindingContext,
  detectFunctionInvocation,
  detectDeadOrUnreachableCode,
  detectPlatformGuards,
  formatUnifiedVerification,
} from './verifier.js';
export { buildCallGraph } from './callgraph.js';
export {
  analyzeReachability,
  getReachabilityForFinding,
  formatCallPath,
  summarizeReachability,
} from './reachability.js';
export { detectSources, hasAnySource } from './taint/sources.js';
export { detectSinks, inferSinkContext, isParameterizedSqlQuery } from './taint/sinks.js';
export { validateSanitizer } from './taint/sanitizers.js';
export { propagateTaint, findPropagatedTaint } from './taint/propagation.js';
export { buildTaintFlow, formatTaintFlow } from './taint/flow.js';
export { verifyTaintFlow } from './taint/verification.js';
export { extractBufferCapacities, resolveLiteralLength } from './memory/buffer-analysis.js';
export { analyzeIntegers } from './memory/integer-analysis.js';
export { analyzeAllocations } from './memory/allocation-analysis.js';
export { analyzeCopyOperation, estimateMaxFormatLength } from './memory/copy-analysis.js';
export { analyzeBoundsAndLifetime } from './memory/bounds-analysis.js';
export { verifyMemorySafety } from './memory/verification.js';
export {
  analyzePlatformContext,
  evaluatePlatformExposure,
  analyzeSandboxBoundaries,
} from './platform.js';
export {
  classifyFinding,
  groupFindings,
  buildClassificationSummary,
  validateClassificationInvariants,
} from './classifier.js';
export { runBenchmark, DEFAULT_BENCHMARK_CASES } from './benchmark.js';
export {
  classifyExecutionContext,
  extractSinkArgument,
  classifyInputProvenance,
} from './context.js';
