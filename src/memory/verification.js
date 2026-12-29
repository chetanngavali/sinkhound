/**
 * Evidence-based memory-safety verification combiner for Sinkhound v2.0.
 *
 * Never confirms a vulnerability solely from an unsafe API name.
 */

import { analyzeIntegers } from './integer-analysis.js';
import { analyzeAllocations } from './allocation-analysis.js';
import { analyzeCopyOperation } from './copy-analysis.js';
import { analyzeBoundsAndLifetime } from './bounds-analysis.js';

/**
 * Evaluate memory-safety signals for a finding at `finding.line`.
 * @param {object} finding
 * @param {object} fileContext
 * @param {object} [options={}]
 * @param {boolean} [options.isInvocation=true]
 * @param {boolean} [options.unreachable=false]
 */
export function verifyMemorySafety(finding, fileContext, options = {}) {
  const { isInvocation = true, unreachable = false } = options;
  const codeLines = fileContext?.codeLines || [];
  const line = finding?.line || 1;
  const evidence = [];

  if (!isInvocation) {
    return {
      verdict: 'LIKELY_FALSE_POSITIVE',
      evidence: ['Unsafe API/macro appears in non-invocation context (declaration/metadata).'],
      copy: null,
      integers: null,
      allocations: null,
      bounds: null,
    };
  }

  if (unreachable) {
    return {
      verdict: 'LIKELY_FALSE_POSITIVE',
      evidence: ['Memory operation appears inside dead or unreachable code.'],
      copy: null,
      integers: null,
      allocations: null,
      bounds: null,
    };
  }

  const copy = analyzeCopyOperation(codeLines, line);
  const integers = analyzeIntegers(codeLines, line);
  const allocations = analyzeAllocations(codeLines, line);
  const bounds = analyzeBoundsAndLifetime(codeLines, line);

  let verdict = 'NEEDS_REVIEW';

  if (copy.status === 'overflow') {
    verdict = 'LIKELY_EXPLOITABLE';
    evidence.push(copy.detail);
  } else if (copy.status === 'fits' || copy.status === 'bounded') {
    verdict = 'PROTECTED';
    evidence.push(copy.detail);
  } else if (copy.status === 'unknown-capacity' || copy.status === 'unknown-source-length') {
    evidence.push(copy.detail);
  } else if (copy.hasFormatStringRisk) {
    verdict = 'NEEDS_REVIEW';
    evidence.push(copy.detail);
  }

  if (allocations.hasUnderAllocation) {
    verdict = 'LIKELY_EXPLOITABLE';
    for (const i of allocations.issues) evidence.push(i.detail);
  } else if (allocations.hasUncheckedAllocation) {
    for (const i of allocations.issues) evidence.push(i.detail);
  }

  if (bounds.hasDoubleFree || bounds.hasUseAfterFree) {
    verdict = 'LIKELY_EXPLOITABLE';
    for (const i of bounds.issues) evidence.push(i.detail);
  } else if (bounds.hasOffByOne) {
    for (const i of bounds.issues) evidence.push(i.detail);
  }

  if (integers.affectsAllocation || integers.hasOverflowRisk || integers.hasNarrowing) {
    if (verdict !== 'LIKELY_EXPLOITABLE') verdict = 'NEEDS_REVIEW';
    for (const i of integers.issues) evidence.push(i.detail);
  }

  if (evidence.length === 0) {
    evidence.push('No concrete overflow, under-allocation, or bounds proof extracted; manual review required.');
  }

  return {
    verdict,
    evidence,
    copy,
    integers,
    allocations,
    bounds,
  };
}
