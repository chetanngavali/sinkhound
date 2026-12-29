import test from 'node:test';
import assert from 'node:assert/strict';

import {
  extractBufferCapacities,
  resolveLiteralLength,
  analyzeIntegers,
  analyzeAllocations,
  analyzeCopyOperation,
  analyzeBoundsAndLifetime,
  verifyMemorySafety,
  analyzePlatformContext,
  evaluatePlatformExposure,
  analyzeSandboxBoundaries,
  verifyFinding,
  formatUnifiedVerification,
} from '../src/index.js';

// --- Buffer analysis ---
test('extractBufferCapacities reads stack char arrays', () => {
  const map = extractBufferCapacities(['char buf[64];']);
  assert.equal(map.get('buf').capacity, 64);
  assert.equal(map.get('buf').kind, 'stack');
});

test('extractBufferCapacities reads malloc numeric capacity', () => {
  const map = extractBufferCapacities(['char *p = malloc(128);']);
  assert.equal(map.get('p').capacity, 128);
  assert.equal(map.get('p').kind, 'heap');
});

test('extractBufferCapacities reads new char[] capacity', () => {
  const map = extractBufferCapacities(['char *out = new char[32];']);
  assert.equal(map.get('out').capacity, 32);
});

test('resolveLiteralLength counts NUL terminator', () => {
  assert.equal(resolveLiteralLength('"hello"'), 6);
  assert.equal(resolveLiteralLength('"a\\nb"'), 4);
  assert.equal(resolveLiteralLength('dynamicVar'), null);
});

// --- Integer analysis ---
test('analyzeIntegers detects allocation multiplication overflow', () => {
  const res = analyzeIntegers(['void *p = malloc(count * elemSize);'], 1);
  assert.equal(res.hasOverflowRisk, true);
});

test('analyzeIntegers detects allocation addition overflow', () => {
  const res = analyzeIntegers(['char *p = malloc(a + b);'], 1);
  assert.equal(res.hasOverflowRisk, true);
});

test('analyzeIntegers detects integer narrowing cast affecting allocation', () => {
  const lines = [
    'uint32_t allocSize = (uint32_t)totalSize;',
    'char *buf = malloc(allocSize);',
  ];
  const res = analyzeIntegers(lines, 2);
  assert.equal(res.hasNarrowing, true);
  assert.equal(res.affectsAllocation, true);
});

// --- Allocation analysis ---
test('analyzeAllocations detects malloc(strlen(s)) missing +1 NUL byte', () => {
  const res = analyzeAllocations(['char *copy = malloc(strlen(src));'], 1);
  assert.equal(res.hasUnderAllocation, true);
});

test('analyzeAllocations detects unchecked malloc result', () => {
  const lines = [
    'char *buf = malloc(64);',
    'strcpy(buf, "ok");',
  ];
  const res = analyzeAllocations(lines, 2);
  assert.equal(res.hasUncheckedAllocation, true);
});

test('analyzeAllocations accepts NULL-checked allocation', () => {
  const lines = [
    'char *buf = malloc(64);',
    'if (!buf) return -1;',
    'strcpy(buf, "ok");',
  ];
  const res = analyzeAllocations(lines, 3);
  assert.equal(res.hasUncheckedAllocation, false);
});

// --- Copy & format-string analysis ---
test('required: strcpy into demonstrably undersized buffer is LIKELY_EXPLOITABLE', () => {
  const lines = [
    'char dest[4];',
    'strcpy(dest, "this_string_is_way_too_long");',
  ];
  const mem = verifyMemorySafety({ line: 2 }, { codeLines: lines });
  assert.equal(mem.verdict, 'LIKELY_EXPLOITABLE');
  assert.equal(mem.copy.status, 'overflow');
});

test('required: strcpy into sufficiently allocated buffer is PROTECTED', () => {
  const lines = [
    'char dest[64];',
    'strcpy(dest, "hello");',
  ];
  const mem = verifyMemorySafety({ line: 2 }, { codeLines: lines });
  assert.equal(mem.verdict, 'PROTECTED');
  assert.equal(mem.copy.status, 'fits');
});

test('required: vsprintf with insufficient capacity is LIKELY_EXPLOITABLE', () => {
  const lines = [
    'char small[16];',
    'vsprintf(small, fmt, args);',
  ];
  const mem = verifyMemorySafety({ line: 2 }, { codeLines: lines });
  assert.equal(mem.verdict, 'LIKELY_EXPLOITABLE');
});

test('bounded snprintf operation is classified PROTECTED', () => {
  const lines = [
    'char buf[64];',
    'snprintf(buf, sizeof(buf), "%s", input);',
  ];
  const mem = verifyMemorySafety({ line: 2 }, { codeLines: lines });
  assert.equal(mem.verdict, 'PROTECTED');
});

test('dynamic format string triggers format-string-risk NEEDS_REVIEW', () => {
  const res = analyzeCopyOperation(['printf(userFmt);'], 1);
  assert.equal(res.hasFormatStringRisk, true);
  assert.equal(res.status, 'format-string-risk');
});

test('required: unknown pointer capacity yields NEEDS_REVIEW', () => {
  const lines = [
    'strcpy(externalPtr, src);',
  ];
  const mem = verifyMemorySafety({ line: 1 }, { codeLines: lines });
  assert.equal(mem.verdict, 'NEEDS_REVIEW');
  assert.equal(mem.copy.status, 'unknown-capacity');
});

// --- Bounds & lifetime ---
test('analyzeBoundsAndLifetime detects off-by-one loop condition', () => {
  const lines = ['for (int i = 0; i <= sizeof(buf); i++) { buf[i] = 0; }'];
  const res = analyzeBoundsAndLifetime(lines, 1);
  assert.equal(res.hasOffByOne, true);
});

test('analyzeBoundsAndLifetime detects double-free', () => {
  const lines = [
    'free(ptr);',
    'free(ptr);',
  ];
  const res = analyzeBoundsAndLifetime(lines, 2);
  assert.equal(res.hasDoubleFree, true);
});

test('analyzeBoundsAndLifetime detects use-after-free', () => {
  const lines = [
    'free(node);',
    'return node->value;',
  ];
  const res = analyzeBoundsAndLifetime(lines, 2);
  assert.equal(res.hasUseAfterFree, true);
});

// --- Required macro & narrowing verification ---
test('required: unsafe macro with no invocation is LIKELY_FALSE_POSITIVE', () => {
  const mem = verifyMemorySafety(
    { line: 1 },
    { codeLines: ['  title: "unsafe strcpy macro",'] },
    { isInvocation: false },
  );
  assert.equal(mem.verdict, 'LIKELY_FALSE_POSITIVE');
});

test('required: integer narrowing affecting allocation size yields NEEDS_REVIEW', () => {
  const lines = [
    'uint16_t n = (uint16_t)bigSize;',
    'char *buf = malloc(n);',
  ];
  const mem = verifyMemorySafety({ line: 2 }, { codeLines: lines });
  assert.equal(mem.verdict, 'NEEDS_REVIEW');
});

// --- Platform analysis ---
test('required: Android-only function on Linux target is PLATFORM_RESTRICTED', () => {
  const raw = [
    '#ifdef ANDROID',
    'provisionDrm();',
    '#endif',
  ];
  const ctx = analyzePlatformContext(raw, 2);
  assert.ok(ctx.activePlatforms.includes('android'));
  const exp = evaluatePlatformExposure(ctx, 'linux');
  assert.equal(exp.status, 'PLATFORM_RESTRICTED');
});

test('preprocessor #elif and #ifndef branches track active and excluded platforms', () => {
  const raw = [
    '#ifdef _WIN32',
    'winCall();',
    '#elif defined(__linux__)',
    'linuxCall();',
    '#endif',
  ];
  const linuxCtx = analyzePlatformContext(raw, 4);
  assert.ok(linuxCtx.activePlatforms.includes('linux'));
  assert.equal(evaluatePlatformExposure(linuxCtx, 'linux').status, 'EXPOSED');
  assert.equal(evaluatePlatformExposure(linuxCtx, 'windows').status, 'PLATFORM_RESTRICTED');
});

// --- Sandbox & trust-boundary analysis ---
test('required: memory corruption inside sandbox is CONTAINED_IN_SANDBOX, not automatically escape', () => {
  const lines = [
    'rlbox::sandbox_invoke(sandbox, parse_frame, data);',
    'strcpy(buf, input);',
  ];
  const sb = analyzeSandboxBoundaries(lines, 2);
  assert.equal(sb.inSandbox, true);
  assert.equal(sb.impact, 'CONTAINED_IN_SANDBOX');
  assert.match(sb.detail, /NOT automatically a sandbox escape/);
});

test('unified 7-section verification report includes all required sections', () => {
  const finding = {
    ruleId: 'CPP-001',
    title: 'Unsafe strcpy',
    category: 'memory',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-120',
    owasp: 'A06:2021',
    file: 'codec.cpp',
    line: 3,
    language: 'cpp',
    match: 'strcpy(dest, "0123456789abcdef")',
  };
  const codeLines = [
    'rlbox::sandbox_invoke(sb, decode);',
    'char dest[4];',
    'strcpy(dest, "0123456789abcdef");',
  ];
  const v = verifyFinding(finding, { codeLines, rawLines: codeLines });
  assert.ok(v.unified.rule);
  assert.ok(v.unified.taint);
  assert.ok(v.unified.memory);
  assert.ok(v.unified.platform);
  assert.ok(v.unified.sandbox);
  assert.ok(v.unified.assessment);
  assert.equal(v.unified.memory.verdict, 'LIKELY_EXPLOITABLE');
  assert.equal(v.unified.sandbox.impact, 'CONTAINED_IN_SANDBOX');

  const formatted = formatUnifiedVerification(v);
  assert.match(formatted, /1\. RULE:/);
  assert.match(formatted, /2\. TAINT:/);
  assert.match(formatted, /3\. CALL GRAPH:/);
  assert.match(formatted, /4\. MEMORY:/);
  assert.match(formatted, /5\. PLATFORM:/);
  assert.match(formatted, /6\. SANDBOX:/);
  assert.match(formatted, /7\. ASSESSMENT:/);
});
