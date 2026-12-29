/**
 * Evidence-based taint flow verdict engine for Sinkhound v2.0.
 *
 * Produces one of:
 *   - 'LIKELY_EXPLOITABLE'
 *   - 'PROTECTED'
 *   - 'UNKNOWN'
 *   - 'LIKELY_FALSE_POSITIVE'
 *   - 'NEEDS_REVIEW'
 */

/**
 * Evaluate a taint flow together with optional reachability & context signals.
 * @param {object} flow result of `buildTaintFlow()`
 * @param {object} [context={}]
 * @param {boolean} [context.isInvocation=true]
 * @param {boolean} [context.unreachable=false]
 * @param {string | null} [context.reachabilityStatus=null]
 * @param {string | null} [context.platformGuard=null]
 */
export function verifyTaintFlow(flow, context = {}) {
  const {
    isInvocation = true,
    unreachable = false,
    reachabilityStatus = null,
    platformGuard = null,
  } = context;

  const evidence = [];

  if (!isInvocation) {
    evidence.push('Finding does not appear in an active sink invocation context.');
    return { verdict: 'LIKELY_FALSE_POSITIVE', evidence };
  }

  if (unreachable) {
    evidence.push('Sink appears inside dead or unreachable code.');
    return { verdict: 'LIKELY_FALSE_POSITIVE', evidence };
  }

  if (flow.parameterizedSql) {
    evidence.push('Parameterized SQL query with bound parameters detected.');
    return { verdict: 'PROTECTED', evidence };
  }

  if (flow.sanitizer?.status === 'effective') {
    evidence.push(flow.sanitizer.detail);
    return { verdict: 'PROTECTED', evidence };
  }

  if (platformGuard && !flow.hasFlow) {
    evidence.push(`Platform-specific or conditionally compiled code (${platformGuard}); attacker control unknown.`);
    return { verdict: 'UNKNOWN', evidence };
  }

  if (reachabilityStatus === 'UNKNOWN' && !flow.hasFlow) {
    evidence.push('Call path involves unresolved dynamic dispatch or reflection; attacker control unknown.');
    return { verdict: 'UNKNOWN', evidence };
  }

  if (flow.hasFlow) {
    evidence.push(`Untrusted ${flow.source.kind} source reaches a ${flow.sink.context} sink (${flow.summaryPath}).`);
    if (flow.crossFile) {
      evidence.push('Data flow crosses a module/file boundary.');
    }
    if (flow.sanitizer?.status === 'wrong-context') {
      evidence.push(flow.sanitizer.detail);
      evidence.push('Manual validation required: sanitizer does not protect this sink context.');
      return { verdict: 'LIKELY_EXPLOITABLE', evidence };
    }
    if (flow.sanitizer?.status === 'unverified-name-only') {
      evidence.push(flow.sanitizer.detail);
      evidence.push('Manual validation required: name-based sanitizer heuristic is NOT trusted.');
      return { verdict: 'NEEDS_REVIEW', evidence };
    }
    evidence.push('No effective sanitization or parameterization identified. Manual validation required.');
    return { verdict: 'LIKELY_EXPLOITABLE', evidence };
  }

  if (flow.sanitizer?.status === 'unverified-name-only') {
    evidence.push(flow.sanitizer.detail);
    return { verdict: 'NEEDS_REVIEW', evidence };
  }

  evidence.push('No attacker-controlled source-to-sink data flow proven.');
  return { verdict: 'UNKNOWN', evidence };
}
