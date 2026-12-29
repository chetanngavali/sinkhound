/**
 * Source-to-sink taint flow builder for Sinkhound v2.0.
 *
 * Combines intra-file propagation (`src/taint/propagation.js`) with cross-file
 * links produced by the existing `src/taint.js` (`buildCrossFileTaint`).
 */

import { detectSources } from './sources.js';
import { inferSinkContext, isParameterizedSqlQuery } from './sinks.js';
import { validateSanitizer } from './sanitizers.js';
import { propagateTaint, findPropagatedTaint } from './propagation.js';

/**
 * Build a structured source-to-sink taint flow record for a single finding.
 * @param {object} finding
 * @param {object} fileContext result of `analyzeFileContext(content, language)`
 * @param {object | null} [crossFileLink=null] link from `buildCrossFileTaint`
 */
export function buildTaintFlow(finding, fileContext, crossFileLink = null) {
  const codeLines = fileContext?.codeLines || [];
  const lineIdx = Math.max(0, (finding?.line || 1) - 1);
  const sinkLine = codeLines[lineIdx] ?? '';
  const sinkContext = inferSinkContext(finding);
  const parameterizedSql = sinkContext === 'sql' && isParameterizedSqlQuery(sinkLine);

  const inlineSources = detectSources(sinkLine);
  const inlineSan = validateSanitizer(sinkLine, sinkContext);
  const propagated = propagateTaint(codeLines, { sinkContext });
  const propRef = findPropagatedTaint(sinkLine, propagated);

  let source = null;
  const propagation = [];
  let sanitizer = inlineSan;
  let crossFile = false;

  if (crossFileLink) {
    crossFile = true;
    source = {
      file: crossFileLink.callerFile,
      line: crossFileLink.callerLine,
      kind: 'cross-file-caller',
      expr: crossFileLink.callerSource,
    };
    const chain = Array.isArray(crossFileLink.chain) ? crossFileLink.chain : [];
    for (const step of chain) {
      propagation.push({ file: crossFileLink.callerFile, line: crossFileLink.callerLine, expr: step });
    }
    if (sanitizer.status === 'none' && finding.sanitizer) {
      sanitizer = validateSanitizer(finding.sanitizer, sinkContext);
    }
  } else if (inlineSources.length > 0) {
    source = {
      file: finding.file,
      line: finding.line,
      kind: inlineSources[0].kind,
      expr: inlineSources[0].match,
    };
  } else if (propRef && propRef.line <= finding.line) {
    source = {
      file: finding.file,
      line: propRef.line,
      kind: propRef.sourceKind,
      expr: propRef.sourceMatch,
    };
    for (const s of propRef.steps) {
      propagation.push({ file: finding.file, line: s.line, expr: s.expr });
    }
    if (sanitizer.status === 'none' && propRef.sanitizer) {
      sanitizer = propRef.sanitizer;
    }
  } else if (finding.tainted && finding.taintSource) {
    crossFile = Boolean(finding.crossFile);
    source = {
      file: finding.file,
      line: finding.line,
      kind: crossFile ? 'cross-file-caller' : 'taint-source',
      expr: finding.taintSource,
    };
  }

  const safeSinkExpr = (finding.category === 'secrets' || (finding.snippet && finding.snippet !== (fileContext?.rawLines?.[lineIdx] ?? '')))
    ? String(finding.snippet || '').trim().slice(0, 120)
    : sinkLine.trim().slice(0, 120);

  const sink = {
    file: finding.file,
    line: finding.line,
    context: sinkContext,
    expr: safeSinkExpr,
    parameterizedSql,
  };

  const flowParts = [];
  if (source) flowParts.push('SOURCE');
  if (propagation.length > 0) {
    for (let i = 0; i < Math.min(3, propagation.length); i += 1) {
      flowParts.push('FUNCTION/VAR');
    }
  }
  flowParts.push('SINK');

  return {
    hasFlow: Boolean(source),
    crossFile,
    source,
    propagation,
    sink,
    sanitizer,
    parameterizedSql,
    summaryPath: flowParts.join(' → '),
  };
}

/**
 * Format a taint verification result as readable multi-line text.
 * @param {object} finding
 * @param {object} flow
 * @param {object} verdict
 */
export function formatTaintFlow(finding, flow, verdict) {
  const lines = [
    'SINKHOUND — TAINT VERIFICATION',
    '',
    `Finding: ${finding.ruleId}`,
    `Category: ${finding.category}`,
    '',
  ];
  if (flow.source) {
    lines.push('SOURCE:');
    lines.push(`  ${flow.source.file}:${flow.source.line}`);
    lines.push(`  ${flow.source.expr}`);
    lines.push('');
  }
  if (flow.propagation.length > 0) {
    lines.push('PROPAGATION:');
    for (const p of flow.propagation) {
      lines.push(`  ${p.file}:${p.line}`);
      lines.push(`  ${p.expr}`);
    }
    lines.push('');
  }
  lines.push('SINK:');
  lines.push(`  ${flow.sink.file}:${flow.sink.line}`);
  lines.push(`  ${flow.sink.expr}`);
  lines.push('');
  lines.push('SANITIZER:');
  lines.push(`  ${flow.sanitizer?.detail || 'None identified'}`);
  lines.push('');
  lines.push('TAINT FLOW:');
  lines.push(`  ${flow.summaryPath}`);
  lines.push('');
  lines.push('VERDICT:');
  lines.push(`  ${verdict.verdict}`);
  lines.push('');
  lines.push('Evidence:');
  for (const e of verdict.evidence) {
    lines.push(`  - ${e}`);
  }
  return lines.join('\n');
}
