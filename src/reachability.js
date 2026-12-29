/**
 * Conservative, recursion-safe reachability analyzer for Sinkhound v2.0.
 *
 * Traces reachable functions from application entry points and public exports.
 * Preserves uncertainty: whenever dynamic dispatch, reflection, callbacks,
 * function pointers, virtual methods, or plugin registration are present,
 * unreferenced functions are classified as `UNKNOWN` rather than `UNREACHABLE`.
 */

import path from 'node:path';

/**
 * Compute reachability for every node in a call graph.
 * @param {object} callGraph result of `buildCallGraph(files)`
 * @returns {{
 *   byNodeId: Map<string, {
 *     status: 'REACHABLE' | 'UNREACHABLE' | 'UNKNOWN',
 *     callPath: string[],
 *     callers: number,
 *     crossFileCallers: number,
 *     isEntryPoint: boolean,
 *     isExported: boolean,
 *     uncertaintyReasons: string[],
 *     reason: string,
 *   }>,
 *   callGraph: object,
 *   stats: { reachable: number, unreachable: number, unknown: number },
 * }}
 */
export function analyzeReachability(callGraph) {
  const byNodeId = new Map();
  const nodes = callGraph?.nodes || new Map();

  // BFS from all entry points with shortest-path tracking and cycle protection
  const reachablePaths = new Map(); // nodeId -> string[]
  const queue = [];

  for (const node of nodes.values()) {
    if (node.isEntryPoint) {
      reachablePaths.set(node.id, [node.name]);
      queue.push(node.id);
    }
  }

  let head = 0;
  while (head < queue.length) {
    const currentId = queue[head];
    head += 1;
    const current = nodes.get(currentId);
    if (!current) continue;
    const basePath = reachablePaths.get(currentId);

    for (const callee of current.callees) {
      if (reachablePaths.has(callee.id)) continue;
      reachablePaths.set(callee.id, [...basePath, callee.name]);
      queue.push(callee.id);
    }
  }

  const stats = { reachable: 0, unreachable: 0, unknown: 0 };

  for (const node of nodes.values()) {
    const callers = node.callers.length;
    const crossFileCallers = node.callers.filter((c) => c.crossFile).length;
    const uncertaintyReasons = node.uncertaintyReasons || [];

    let status;
    let callPath = [];
    let reason;

    if (reachablePaths.has(node.id)) {
      status = 'REACHABLE';
      callPath = reachablePaths.get(node.id);
      if (callPath.length > 1) {
        reason = `Reachable from entry point via ${callPath.join(' -> ')}.`;
      } else if (node.isExported) {
        reason = 'Publicly exported function (potential external entry point).';
      } else {
        reason = 'Entry point function.';
      }
      stats.reachable += 1;
    } else if (uncertaintyReasons.length > 0) {
      status = 'UNKNOWN';
      reason = `No direct caller found, but dynamic dispatch uncertainty present (${uncertaintyReasons.join(', ')}).`;
      stats.unknown += 1;
    } else {
      status = 'UNREACHABLE';
      reason = 'No direct caller or entry-point path found and no dynamic dispatch detected in file.';
      stats.unreachable += 1;
    }

    byNodeId.set(node.id, {
      status,
      callPath,
      callers,
      crossFileCallers,
      isEntryPoint: node.isEntryPoint,
      isExported: node.isExported,
      uncertaintyReasons,
      reason,
    });
  }

  return { byNodeId, callGraph, stats };
}

/**
 * Look up the enclosing function's reachability record for a finding.
 * @param {object} finding
 * @param {object} reachability result of `analyzeReachability(callGraph)`
 */
export function getReachabilityForFinding(finding, reachability) {
  if (!finding || !reachability?.callGraph?.byFile) return null;
  const normPath = path.normalize(finding.absolutePath || finding.file);
  const fileNodes = reachability.callGraph.byFile.get(normPath);
  if (!fileNodes || fileNodes.length === 0) return null;

  // Pick innermost matching function containing finding.line
  let best = null;
  for (const node of fileNodes) {
    if (finding.line >= node.startLine && finding.line <= node.endLine) {
      if (!best || (node.endLine - node.startLine) < (best.endLine - best.startLine)) {
        best = node;
      }
    }
  }
  if (!best) return null;
  const info = reachability.byNodeId.get(best.id);
  if (!info) return null;
  return {
    functionName: best.name,
    nodeId: best.id,
    crossFile: info.crossFileCallers > 0,
    ...info,
  };
}

/**
 * Format a call path as an indented tree string for reports.
 * @param {string[]} callPath
 */
export function formatCallPath(callPath) {
  if (!Array.isArray(callPath) || callPath.length === 0) return '';
  return callPath
    .map((name, idx) => (idx === 0 ? `${name}()` : `${'  '.repeat(idx - 1)}  └── ${name}()`))
    .join('\n');
}

/**
 * Return the summary counts from a reachability analysis result.
 * @param {object} reachability
 */
export function summarizeReachability(reachability) {
  return reachability?.stats || { reachable: 0, unreachable: 0, unknown: 0 };
}
