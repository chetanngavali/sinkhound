import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  scan,
  scanSource,
  RULES,
  getRuleById,
  getRules,
  formatReport,
  shannonEntropy,
  isPlaceholderSecret,
  looksLikeRealSecret,
  maskSecret,
  writeBaseline,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'sinkhound.js');
const VULN_DIR = path.join(__dirname, 'fixtures', 'vulnerable');
const CLEAN_DIR = path.join(__dirname, 'fixtures', 'clean');

test('rule catalog has valid unique IDs and metadata', () => {
  assert.ok(RULES.length >= 60, `Expected at least 60 rules, got ${RULES.length}`);
  const seen = new Set();
  for (const rule of RULES) {
    assert.ok(!seen.has(rule.id), `Duplicate rule ID: ${rule.id}`);
    seen.add(rule.id);
    assert.ok(rule.title && rule.category && rule.severity && rule.cwe && rule.owasp);
    assert.ok(rule.pattern instanceof RegExp);
    assert.ok(rule.remediation);
    assert.ok(rule.example?.bad && rule.example?.good);
  }
  assert.equal(getRuleById('inj-001')?.id, 'INJ-001');
  const critRules = getRules({ minSeverity: 'critical' });
  assert.ok(critRules.length > 0 && critRules.every((r) => r.severity === 'critical'));
});

test('entropy and placeholder secret helpers reduce false positives', () => {
  assert.ok(shannonEntropy('aaaaaa') < 0.1);
  assert.ok(shannonEntropy('k9!fP2#mQ8xR4zL7vN1w') > 3.8);
  assert.equal(isPlaceholderSecret('your_api_key_here'), true);
  assert.equal(isPlaceholderSecret('changeme'), true);
  assert.equal(isPlaceholderSecret('xxxxxxxxxxxx'), true);
  assert.equal(looksLikeRealSecret('example_token_value_12345'), false);
  assert.equal(looksLikeRealSecret('k9!fP2#mQ8xR4zL7vN1w'), true);
  assert.equal(maskSecret('sk-proj-1234567890abcdef'), 'sk-pro...cdef');
  assert.equal(maskSecret('short'), '***');
});

test('scanner catches multi-language vulnerabilities and tracks taint flow', () => {
  const report = scan(VULN_DIR, { useGitignore: false });
  const ids = new Set(report.findings.map((f) => f.ruleId));

  // JS findings
  assert.ok(ids.has('INJ-001'), 'Should detect SQLi template literal');
  assert.ok(ids.has('INJ-003'), 'Should detect exec() command injection');
  assert.ok(ids.has('INJ-005'), 'Should detect eval()');
  assert.ok(ids.has('FS-001'), 'Should detect path traversal');
  assert.ok(ids.has('CRY-001'), 'Should detect MD5 weak hash');
  assert.ok(ids.has('CRY-004'), 'Should detect rejectUnauthorized: false');
  assert.ok(ids.has('SEC-009'), 'Should detect DB URI with embedded credentials');

  // Verify taint tracking linked cleanId back to req.query.id
  const sqli = report.findings.find((f) => f.ruleId === 'INJ-001' && f.file.endsWith('app.js'));
  assert.ok(sqli, 'Missing INJ-001 finding in app.js');
  assert.equal(sqli.tainted, true);
  assert.match(sqli.taintSource, /cleanId/);

  // Verify inline suppression worked on eval('1 + 1')
  const evalFindings = report.findings.filter((f) => f.ruleId === 'INJ-005' && f.file.endsWith('app.js'));
  assert.equal(evalFindings.length, 1, 'Expected only unsuppressed eval() to be reported');
  assert.ok(report.stats.suppressedInline >= 1);

  // Secret value must be masked by default
  const dbSecret = report.findings.find((f) => f.ruleId === 'SEC-009');
  assert.ok(!dbSecret.snippet.includes('S3cr3tTestPass99'), 'Secret should be masked in report snippet');

  // Python findings
  assert.ok(ids.has('PY-001'), 'Should detect Python subprocess shell=True');
  assert.ok(ids.has('PY-002'), 'Should detect Python f-string SQLi');
  assert.ok(ids.has('SUP-001'), 'Should detect pickle.loads');
  assert.ok(ids.has('SUP-002'), 'Should detect unsafe yaml.load');

  // PHP findings
  assert.ok(ids.has('PHP-001'), 'Should detect PHP system()');
  assert.ok(ids.has('PHP-002'), 'Should detect PHP LFI include()');
  assert.ok(ids.has('PHP-003'), 'Should detect PHP unescaped echo');

  // Dockerfile findings
  assert.ok(ids.has('SUP-005'), 'Should detect curl | bash');
  assert.ok(ids.has('SUP-006'), 'Should detect :latest tag');
  assert.ok(ids.has('SUP-007'), 'Should detect USER root');

  assert.ok(report.stats.score < 50);
});

test('clean fixtures produce zero findings and A+ grade', () => {
  const report = scan(CLEAN_DIR, { useGitignore: false });
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings, null, 2));
  assert.equal(report.stats.score, 100);
  assert.equal(report.stats.grade, 'A+');
});

test('secret rules still scan comments while non-secret rules ignore comments', () => {
  const sample = [
    '// eval(req.body.code);',
    '// const db = "postgres://admin:RealP4ssword99@prod.db/main";',
  ].join('\n');
  const { findings } = scanSource(sample, { filePath: 'demo.js', language: 'javascript' });
  assert.equal(findings.some((f) => f.ruleId === 'INJ-005'), false);
  assert.equal(findings.some((f) => f.ruleId === 'SEC-009'), true);
});

test('all report formats render cleanly and SARIF/JSON/HTML are valid', () => {
  const report = scan(VULN_DIR, { useGitignore: false });

  const jsonOut = formatReport(report, 'json');
  const parsedJson = JSON.parse(jsonOut);
  assert.equal(parsedJson.tool, 'sinkhound');
  assert.equal(parsedJson.findings.length, report.findings.length);

  const sarifOut = formatReport(report, 'sarif');
  const parsedSarif = JSON.parse(sarifOut);
  assert.equal(parsedSarif.version, '2.1.0');
  assert.equal(parsedSarif.runs[0].results.length, report.findings.length);

  const htmlOut = formatReport(report, 'html');
  assert.match(htmlOut, /<!DOCTYPE html>/);
  assert.match(htmlOut, /SINKHOUND SECURITY REPORT/);
  assert.ok(!htmlOut.includes('S3cr3tTestPass99'), 'HTML report must not expose raw secrets');

  const mdOut = formatReport(report, 'markdown');
  assert.match(mdOut, /## Sinkhound Security Report/);

  const compactOut = formatReport(report, 'compact');
  assert.match(compactOut, /INJ-001/);

  const prettyOut = formatReport(report, 'pretty', { color: false });
  assert.match(prettyOut, /SINKHOUND/);
  assert.match(prettyOut, /Taint flow:/);
});

test('baseline suppresses acknowledged findings', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sinkhound-test-'));
  try {
    const baselinePath = path.join(tmpDir, 'baseline.json');
    const firstReport = scan(VULN_DIR, { useGitignore: false });
    assert.ok(firstReport.findings.length > 0);
    writeBaseline(baselinePath, firstReport);

    const secondReport = scan(VULN_DIR, { useGitignore: false, baseline: baselinePath });
    assert.equal(secondReport.findings.length, 0);
    assert.equal(secondReport.stats.baselineSkipped, firstReport.findings.length);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI flags and exit codes work end to end', () => {
  const helpRes = spawnSync(process.execPath, [BIN, '--help'], { encoding: 'utf8' });
  assert.equal(helpRes.status, 0);
  assert.match(helpRes.stdout, /sinkhound/);

  const explainRes = spawnSync(process.execPath, [BIN, 'explain', 'INJ-001'], { encoding: 'utf8' });
  assert.equal(explainRes.status, 0);
  assert.match(explainRes.stdout, /CWE-89/);

  const vulnRes = spawnSync(process.execPath, [BIN, VULN_DIR, '--json', '--fail-on', 'high'], { encoding: 'utf8' });
  assert.equal(vulnRes.status, 1);
  const parsed = JSON.parse(vulnRes.stdout);
  assert.ok(parsed.stats.totalFindings > 0);

  const cleanRes = spawnSync(process.execPath, [BIN, CLEAN_DIR, '--fail-on', 'low'], { encoding: 'utf8' });
  assert.equal(cleanRes.status, 0);
});

test('version is consistent across package.json, scanner report, and CLI', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const report = scan(CLEAN_DIR, { useGitignore: false });
  const cliVersion = spawnSync(process.execPath, [BIN, '--version'], { encoding: 'utf8' });
  assert.equal(pkg.version, '1.1.0');
  assert.equal(report.version, pkg.version);
  assert.equal(cliVersion.status, 0);
  assert.match(cliVersion.stdout.trim(), new RegExp(pkg.version.replace(/\./g, '\\.')));
});

test('tokenizer skips code-execution rules inside string literals but flags template expressions', () => {
  const sample = [
    'const help = "never call eval(userInput) in production";',
    'const doc = `avoid exec(cmd) here`;',
    'const real = `${eval(input)}`;',
  ].join('\n');
  const { findings } = scanSource(sample, { filePath: 'syntax.js', language: 'javascript' });
  const evalFindings = findings.filter((f) => f.ruleId === 'INJ-005');
  const execFindings = findings.filter((f) => f.ruleId === 'INJ-003');
  assert.equal(evalFindings.length, 1, 'Only eval() inside template expression should be flagged');
  assert.equal(evalFindings[0].line, 3);
  assert.equal(execFindings.length, 0, 'exec() inside template literal text should be ignored');
});

test('multi-hop taint tracking records provenance chains and recognizes sanitizers', () => {
  const unsanitized = [
    'const step1 = req.query.id;',
    'const step2 = step1.trim();',
    'const step3 = step2.toLowerCase();',
    'const step4 = step3;',
    'db.query(`SELECT * FROM users WHERE id = ${step4}`);',
  ].join('\n');
  const res1 = scanSource(unsanitized, { filePath: 'flow.js', language: 'javascript' });
  const sqli1 = res1.findings.find((f) => f.ruleId === 'INJ-001');
  assert.ok(sqli1, 'Should detect INJ-001');
  assert.equal(sqli1.tainted, true);
  assert.equal(sqli1.sanitized, false);
  assert.ok(Array.isArray(sqli1.taintChain) && sqli1.taintChain.includes('step4'));

  const sanitized = [
    'const rawId = req.query.id;',
    'const safeId = parseInt(rawId, 10);',
    'db.query(`SELECT * FROM users WHERE id = ${safeId}`);',
  ].join('\n');
  const res2 = scanSource(sanitized, { filePath: 'safe-flow.js', language: 'javascript' });
  const sqli2 = res2.findings.find((f) => f.ruleId === 'INJ-001');
  assert.ok(sqli2, 'Should still surface SQLi pattern for parameterized-query migration');
  assert.equal(sqli2.tainted, false);
  assert.equal(sqli2.sanitized, true);
  assert.equal(sqli2.sanitizer, 'parseInt');
  assert.equal(sqli2.confidence, 'medium');
});

test('suppression audit records suppressed inline findings', () => {
  const sample = [
    '// sinkhound-ignore-next-line INJ-005',
    'eval("1 + 1");',
  ].join('\n');
  const { findings, suppressed, suppressedDetails } = scanSource(sample, {
    filePath: 'suppressed.js',
    language: 'javascript',
  });
  assert.equal(findings.length, 0);
  assert.equal(suppressed, 1);
  assert.equal(suppressedDetails.length, 1);
  assert.equal(suppressedDetails[0].ruleId, 'INJ-005');
  assert.equal(suppressedDetails[0].line, 2);
  assert.equal(suppressedDetails[0].reason, 'inline-ignore');
});
