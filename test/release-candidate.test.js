import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  scan,
  scanSource,
  verifyMemorySafety,
  buildTaintFlow,
  verifyTaintFlow,
  classifyFinding,
  evaluatePlatformExposure,
  analyzeSandboxBoundaries,
  validateClassificationInvariants,
  formatReport,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VULN_DIR = path.join(__dirname, 'fixtures', 'vulnerable');
const CLEAN_DIR = path.join(__dirname, 'fixtures', 'clean');

test('RC-1: genuinely vulnerable strcpy() fixture must NOT become PROTECTED', () => {
  const lines = [
    'void copy_name(const char *src) {',
    '  char dest[8];',
    '  strcpy(dest, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");',
    '}',
  ];
  const mem = verifyMemorySafety({ line: 3 }, { codeLines: lines });
  assert.notEqual(mem.verdict, 'PROTECTED');
  assert.equal(mem.verdict, 'LIKELY_EXPLOITABLE');
});

test('RC-2: safe parameterized SQL query must NOT become LIKELY_EXPLOITABLE', () => {
  const lines = [
    'const userId = req.query.id;',
    'db.query("SELECT * FROM users WHERE id = $1", [userId]);',
  ];
  const flow = buildTaintFlow(
    { ruleId: 'INJ-001', category: 'injection', file: 'safe.js', line: 2 },
    { codeLines: lines },
  );
  const verdict = verifyTaintFlow(flow);
  assert.notEqual(verdict.verdict, 'LIKELY_EXPLOITABLE');
  assert.equal(verdict.verdict, 'PROTECTED');
});

test('RC-3: vulnerable cross-file taint flow retains full evidence after classification and confirms', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-rc3-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, 'db.js'),
      [
        'export function runQuery(db, id) {',
        '  return db.query(`SELECT * FROM users WHERE id = ${id}`);',
        '}',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpDir, 'routes.js'),
      [
        'import { runQuery } from "./db.js";',
        'export function handle(req, db) {',
        '  const id = req.query.id;',
        '  return runQuery(db, id);',
        '}',
      ].join('\n'),
      'utf8',
    );
    const report = scan(tmpDir, { useGitignore: false });
    const sqli = report.findings.find((f) => f.ruleId === 'INJ-001');
    assert.ok(sqli, 'Should find INJ-001');
    const cls = sqli.verification.classification;
    assert.equal(cls.verdict, 'confirmed');
    assert.equal(sqli.verification.taint.flow.crossFile, true);
    assert.ok(cls.traceability.taintPath.includes('SOURCE'));
    assert.ok(cls.traceability.taintPath.includes('SINK'));
    assert.ok(cls.rationale.length >= 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('RC-4: conflicting evidence produces explainable non-confirmed verdict', () => {
  const cls = classifyFinding(
    { ruleId: 'INJ-001', severity: 'high', confidence: 'high', file: 'a.js', line: 5, column: 1 },
    {
      score: 90,
      context: { isInvocation: true, unreachable: false },
      taint: { verdict: 'LIKELY_EXPLOITABLE', evidence: ['flow'], flow: { hasFlow: true, summaryPath: 'SOURCE → SINK' } },
      memory: { verdict: 'PROTECTED', evidence: ['bounded'], copy: { status: 'bounded' } },
      reachability: { status: 'REACHABLE', callers: 1, callPath: ['main', 'f'] },
      platform: { exposure: { status: 'ALL_PLATFORMS', detail: 'All' } },
      sandbox: { inSandbox: false, impact: 'UNCONTAINED' },
    },
  );
  assert.notEqual(cls.verdict, 'confirmed');
  assert.ok(cls.conflicts.length >= 1);
  assert.ok(cls.rationale.length >= 1);
});

test('RC-5: classification never mutates severity, original finding fields, or source locations', () => {
  const report = scan(VULN_DIR, { useGitignore: false });
  const inv = validateClassificationInvariants(report.findings);
  assert.equal(inv.ok, true, JSON.stringify(inv.violations));

  // Known-positive vulnerable fixtures must produce multiple confirmed findings (not under-classifying!)
  assert.ok(
    report.stats.classification.byVerdict.confirmed >= 3,
    `Expected >= 3 confirmed findings on vulnerable fixtures, got ${JSON.stringify(report.stats.classification.byVerdict)}`,
  );

  for (const f of report.findings) {
    const cls = f.verification.classification;
    assert.equal(cls.severity, f.severity);
    assert.equal(cls.originalFinding.ruleId, f.ruleId);
    assert.equal(cls.originalFinding.file, f.file);
    assert.equal(cls.originalFinding.line, f.line);
    assert.equal(cls.traceability.location, `${f.file}:${f.line}:${f.column}`);
  }
});

test('RC-6: Markdown, JSON, and Pretty reports agree on final verdict counts', () => {
  const report = scan(VULN_DIR, { useGitignore: false });
  const parsedJson = JSON.parse(formatReport(report, 'json'));
  const md = formatReport(report, 'markdown');
  const pretty = formatReport(report, 'pretty', { color: false });

  const bv = parsedJson.stats.classification.byVerdict;
  const expectedMdRow = `| ${bv.confirmed || 0} | ${bv.likely || 0} | ${bv['needs-review'] || 0} | ${bv['likely-false-positive'] || 0} |`;
  assert.ok(md.includes(expectedMdRow), `Markdown summary row mismatch. Expected: ${expectedMdRow}`);
  assert.match(pretty, new RegExp(`${bv.confirmed || 0} confirmed`));
  assert.match(pretty, new RegExp(`${bv.likely || 0} likely`));
  assert.match(pretty, new RegExp(`${bv['needs-review'] || 0} needs-review`));
  assert.match(pretty, new RegExp(`${bv['likely-false-positive'] || 0} likely-fp`));
});

test('RC-7: unknown platform exposure is NOT treated as proof of safety', () => {
  const exp = evaluatePlatformExposure(null, 'linux');
  assert.equal(exp.status, 'UNKNOWN');
  const cls = classifyFinding(
    { ruleId: 'INJ-001', severity: 'high', confidence: 'medium', file: 'u.js', line: 1, column: 1 },
    {
      score: 50,
      context: { isInvocation: true, unreachable: false },
      taint: { verdict: 'UNKNOWN', evidence: [], flow: { hasFlow: false, summaryPath: 'SINK' } },
      memory: { verdict: 'NEEDS_REVIEW', evidence: [], copy: null },
      reachability: null,
      platform: { exposure: exp },
      sandbox: { inSandbox: false, impact: 'UNCONTAINED' },
    },
  );
  assert.notEqual(cls.verdict, 'likely-false-positive');
  assert.equal(cls.verdict, 'needs-review');
});

test('RC-8: sandbox-contained memory corruption is NOT reported as sandbox escape', () => {
  const lines = [
    'rlbox::sandbox_invoke(sb, decode_frame, buf);',
    'char small[8];',
    'strcpy(small, "AAAAAAAAAAAAAAAAAAAAAAAA");',
  ];
  const sb = analyzeSandboxBoundaries(lines, 3);
  assert.equal(sb.inSandbox, true);
  assert.equal(sb.impact, 'CONTAINED_IN_SANDBOX');
  assert.notEqual(sb.impact, 'SANDBOX_ESCAPE');
  assert.match(sb.detail, /NOT automatically a sandbox escape/);
});

test('RC-9: clean fixture scan yields zero findings and Grade A+', () => {
  const report = scan(CLEAN_DIR, { useGitignore: false });
  assert.equal(report.findings.length, 0);
  assert.equal(report.stats.score, 100);
  assert.equal(report.stats.grade, 'A+');
});

test('RC-10: scanSource preserves inline verification & classification on direct API call', () => {
  const sample = 'const id = req.query.id;\ndb.query(`SELECT * FROM t WHERE id = ${id}`);\n';
  const res = scanSource(sample, { filePath: 'api.js', language: 'javascript' });
  const sqli = res.findings.find((f) => f.ruleId === 'INJ-001');
  assert.ok(sqli);
  assert.equal(sqli.verification.classification.verdict, 'confirmed');
});
