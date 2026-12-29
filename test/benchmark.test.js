import test from 'node:test';
import assert from 'node:assert/strict';

import {
  estimateMaxFormatLength,
  analyzeCopyOperation,
  verifyMemorySafety,
  runBenchmark,
  DEFAULT_BENCHMARK_CASES,
} from '../src/index.js';

test('estimateMaxFormatLength computes bounded integer/pointer widths and rejects unbounded %s', () => {
  assert.equal(estimateMaxFormatLength('"%d"'), 12); // 11 digits/sign + NUL
  assert.equal(estimateMaxFormatLength('"%ld"'), 22); // 21 + NUL
  assert.equal(estimateMaxFormatLength('"%.8s"'), 9); // precision-capped %s
  assert.equal(estimateMaxFormatLength('"%s"'), null); // unbounded %s
  assert.equal(estimateMaxFormatLength('dynamicFmt'), null);
});

test('sprintf with constant bounded integer format is PROTECTED when buffer fits, LIKELY_EXPLOITABLE when too small', () => {
  const safeLines = ['char buf[32];', 'sprintf(buf, "%d", count);'];
  const safeMem = verifyMemorySafety({ line: 2 }, { codeLines: safeLines });
  assert.equal(safeMem.copy.status, 'fits');
  assert.equal(safeMem.verdict, 'PROTECTED');

  const smallLines = ['char buf[4];', 'sprintf(buf, "%d", count);'];
  const smallMem = verifyMemorySafety({ line: 2 }, { codeLines: smallLines });
  assert.equal(smallMem.copy.status, 'overflow');
  assert.equal(smallMem.verdict, 'LIKELY_EXPLOITABLE');

  const dynLines = ['char buf[64];', 'sprintf(buf, "%s", unknownStr);'];
  const dynOp = analyzeCopyOperation(dynLines, 2);
  assert.equal(dynOp.status, 'unknown-source-length');
});

test('strcpy with unknown source length yields NEEDS_REVIEW, never auto-exploitable', () => {
  const lines = ['char buf[64];', 'strcpy(buf, unknownSrc);'];
  const mem = verifyMemorySafety({ line: 2 }, { codeLines: lines });
  assert.equal(mem.verdict, 'NEEDS_REVIEW');
  assert.equal(mem.copy.status, 'unknown-source-length');
});

test('multi-language benchmark achieves high precision, recall, and 0% FPR on separate TP/FP corpora', () => {
  assert.ok(DEFAULT_BENCHMARK_CASES.length >= 25);
  const result = runBenchmark();
  assert.equal(result.summary.fp, 0, JSON.stringify(result.details.filter((d) => d.outcome === 'FP'), null, 2));
  assert.equal(result.summary.fn, 0, JSON.stringify(result.details.filter((d) => d.outcome === 'FN'), null, 2));
  assert.equal(result.summary.precision, 1);
  assert.equal(result.summary.recall, 1);
  assert.equal(result.summary.falsePositiveRate, 0);

  // Ensure all 7 core language families are represented
  for (const lang of ['javascript', 'python', 'php', 'c', 'go', 'java', 'ruby']) {
    assert.ok(result.byLanguage[lang]?.total >= 2, `Missing benchmark coverage for ${lang}`);
  }
});
