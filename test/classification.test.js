import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  classifyFinding,
  groupFindings,
  buildClassificationSummary,
  validateClassificationInvariants,
  formatReport,
  scan,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'sinkhound.js');
const VULN_DIR = path.join(__dirname, 'fixtures', 'vulnerable');

function baseFinding(overrides = {}) {
  return {
    ruleId: 'INJ-001',
    severity: 'medium',
    confidence: 'high',
    file: 'src/app.js',
    line: 10,
    column: 4,
    ...overrides,
  };
}

function baseVerification(overrides = {}) {
  return {
    score: 85,
    context: { isInvocation: true, unreachable: false },
    taint: { verdict: 'UNKNOWN', evidence: [], flow: { hasFlow: false, summaryPath: 'SINK' } },
    memory: { verdict: 'NEEDS_REVIEW', evidence: [], copy: null },
    reachability: { status: 'REACHABLE', callers: 1, callPath: ['main', 'handler'] },
    platform: { exposure: { status: 'ALL_PLATFORMS', detail: 'All' } },
    sandbox: { inSandbox: false, impact: 'UNCONTAINED' },
    ...overrides,
  };
}

test('classifier keeps confidence strictly separate from severity', () => {
  const f = baseFinding({ severity: 'low', confidence: 'high' });
  const v = baseVerification({
    taint: { verdict: 'LIKELY_EXPLOITABLE', evidence: ['taint'], flow: { hasFlow: true, summaryPath: 'SOURCE → SINK' } },
  });
  const cls = classifyFinding(f, v);
  assert.equal(cls.severity, 'low');
  assert.equal(cls.confidence.label, 'high');
});

test('classifier never confirms solely from high rule confidence', () => {
  const cls = classifyFinding(baseFinding({ confidence: 'high' }), baseVerification({ score: 95 }));
  assert.notEqual(cls.verdict, 'confirmed');
  assert.equal(cls.verdict, 'needs-review');
});

test('classifier never confirms solely from reachability', () => {
  const cls = classifyFinding(baseFinding(), baseVerification({
    reachability: { status: 'REACHABLE', callers: 5, callPath: ['main', 'a', 'b'] },
  }));
  assert.notEqual(cls.verdict, 'confirmed');
  assert.equal(cls.verdict, 'needs-review');
});

test('classifier confirms proven taint flow on active invocation without conflicts', () => {
  const cls = classifyFinding(baseFinding({ severity: 'critical' }), baseVerification({
    taint: { verdict: 'LIKELY_EXPLOITABLE', evidence: ['flow'], flow: { hasFlow: true, summaryPath: 'SOURCE → SINK' } },
  }));
  assert.equal(cls.verdict, 'confirmed');
  assert.equal(cls.verificationStatus, 'verified');
});

test('classifier confirms proven memory overflow on active invocation without conflicts', () => {
  const cls = classifyFinding(baseFinding({ ruleId: 'CPP-001', severity: 'high' }), baseVerification({
    memory: { verdict: 'LIKELY_EXPLOITABLE', evidence: ['overflow'], copy: { status: 'overflow' } },
  }));
  assert.equal(cls.verdict, 'confirmed');
});

test('classifier preserves conflicting taint vs protected evidence as likely', () => {
  const cls = classifyFinding(baseFinding(), baseVerification({
    taint: { verdict: 'LIKELY_EXPLOITABLE', evidence: ['flow'], flow: { hasFlow: true, summaryPath: 'SOURCE → SINK' } },
    memory: { verdict: 'PROTECTED', evidence: ['fits'], copy: { status: 'fits' } },
  }));
  assert.equal(cls.verdict, 'likely');
  assert.equal(cls.verificationStatus, 'verified-with-conflicts');
  assert.ok(cls.conflicts.length >= 1);
});

test('classifier preserves platform-restricted conflict', () => {
  const cls = classifyFinding(baseFinding(), baseVerification({
    taint: { verdict: 'LIKELY_EXPLOITABLE', evidence: ['flow'], flow: { hasFlow: true, summaryPath: 'SOURCE → SINK' } },
    platform: { exposure: { status: 'PLATFORM_RESTRICTED', detail: 'android only' } },
  }));
  assert.equal(cls.verdict, 'likely');
  assert.ok(cls.conflicts.some((c) => /platform-restricted/i.test(c)));
});

test('classifier preserves sandbox containment conflict', () => {
  const cls = classifyFinding(baseFinding(), baseVerification({
    memory: { verdict: 'LIKELY_EXPLOITABLE', evidence: ['overflow'], copy: { status: 'overflow' } },
    sandbox: { inSandbox: true, impact: 'CONTAINED_IN_SANDBOX' },
  }));
  assert.equal(cls.verdict, 'likely');
  assert.ok(cls.conflicts.some((c) => /sandbox/i.test(c)));
});

test('classifier tracks missing evidence explicitly', () => {
  const cls = classifyFinding(baseFinding(), baseVerification({
    reachability: null,
    memory: { verdict: 'NEEDS_REVIEW', evidence: [], copy: { status: 'unknown-capacity' } },
  }));
  assert.ok(cls.missingEvidence.includes('no-call-graph'));
  assert.ok(cls.missingEvidence.includes('no-taint-source-proven'));
  assert.ok(cls.missingEvidence.includes('unknown-buffer-capacity'));
});

test('classifier marks non-invocation context as likely-false-positive', () => {
  const cls = classifyFinding(baseFinding(), baseVerification({
    context: { isInvocation: false, unreachable: false },
  }));
  assert.equal(cls.verdict, 'likely-false-positive');
  assert.equal(cls.verificationStatus, 'likely-fp');
});

test('classifier marks unreachable dead code as likely-false-positive', () => {
  const cls = classifyFinding(baseFinding(), baseVerification({
    context: { isInvocation: true, unreachable: true },
  }));
  assert.equal(cls.verdict, 'likely-false-positive');
});

test('classifier marks verified protected finding as likely-false-positive (protected)', () => {
  const cls = classifyFinding(baseFinding(), baseVerification({
    taint: { verdict: 'PROTECTED', evidence: ['parameterized'], flow: { hasFlow: true, summaryPath: 'SOURCE → SINK' } },
  }));
  assert.equal(cls.verdict, 'likely-false-positive');
  assert.equal(cls.verificationStatus, 'protected');
});

test('classifier never silently suppresses uncertain findings', () => {
  const cls = classifyFinding(baseFinding(), baseVerification({
    reachability: { status: 'UNKNOWN', callers: 0, callPath: [] },
  }));
  assert.equal(cls.verificationStatus, 'uncertain');
  assert.equal(cls.suppressed, false);
});

test('classifier preserves originalFinding metadata and exact traceability location', () => {
  const f = baseFinding({ file: 'src/routes/user.js', line: 42, column: 7, severity: 'high' });
  const cls = classifyFinding(f, baseVerification());
  assert.equal(cls.originalFinding.ruleId, 'INJ-001');
  assert.equal(cls.originalFinding.severity, 'high');
  assert.equal(cls.traceability.location, 'src/routes/user.js:42:7');
  assert.deepEqual(cls.traceability.callPath, ['main', 'handler']);
});

test('groupFindings groups by verdict, severity, and verification status', () => {
  const report = scan(VULN_DIR, { useGitignore: false });
  const grouped = groupFindings(report.findings);
  assert.ok(grouped.byVerdict);
  assert.ok(grouped.bySeverity);
  assert.ok(grouped.byVerificationStatus);
  const verdictSum = Object.values(grouped.byVerdict).reduce((a, l) => a + l.length, 0);
  assert.equal(verdictSum, report.findings.length);
});

test('buildClassificationSummary counts match total findings', () => {
  const report = scan(VULN_DIR, { useGitignore: false });
  const sum = buildClassificationSummary(report.findings);
  const total = Object.values(sum.byVerdict).reduce((a, n) => a + n, 0);
  assert.equal(total, report.findings.length);
});

test('validateClassificationInvariants passes on real vulnerable fixture scan', () => {
  const report = scan(VULN_DIR, { useGitignore: false });
  const check = validateClassificationInvariants(report.findings);
  assert.equal(check.ok, true, JSON.stringify(check.violations));
});

test('JSON reporter includes classification payload and stats.classification', () => {
  const report = scan(VULN_DIR, { useGitignore: false });
  const parsed = JSON.parse(formatReport(report, 'json'));
  assert.ok(parsed.stats.classification);
  assert.ok(parsed.findings[0].verification.classification);
});

test('Markdown reporter includes Verification Summary table and verdict column', () => {
  const report = scan(VULN_DIR, { useGitignore: false });
  const md = formatReport(report, 'markdown');
  assert.match(md, /### Verification Summary/);
  assert.match(md, /\| Confirmed \| Likely \| Needs Review \| Likely False Positive \|/);
});

test('Pretty reporter displays Verification breakdown line and CLI remains compatible', () => {
  const report = scan(VULN_DIR, { useGitignore: false });
  const pretty = formatReport(report, 'pretty', { color: false });
  assert.match(pretty, /Verification:/);
  assert.match(pretty, /confirmed/);

  const res = spawnSync(process.execPath, [BIN, VULN_DIR, '--json', '--fail-on', 'high'], { encoding: 'utf8' });
  assert.equal(res.status, 1);
  const parsed = JSON.parse(res.stdout);
  assert.ok(parsed.stats.classification.byVerdict);
});
