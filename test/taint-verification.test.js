import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  detectSources,
  detectSinks,
  inferSinkContext,
  isParameterizedSqlQuery,
  validateSanitizer,
  propagateTaint,
  findPropagatedTaint,
  buildTaintFlow,
  formatTaintFlow,
  verifyTaintFlow,
  scan,
} from '../src/index.js';

// --- Source detection ---
test('detectSources identifies HTTP request headers and params', () => {
  const hits = detectSources('const u = req.query.username;');
  assert.ok(hits.some((h) => h.kind === 'http-request'));
});

test('detectSources identifies URL/query sources', () => {
  const hits = detectSources('const q = new URLSearchParams(window.location.search);');
  assert.ok(hits.some((h) => h.kind === 'url-query'));
});

test('detectSources identifies file and env inputs', () => {
  assert.ok(detectSources('const v = process.env.USER_CMD;').some((h) => h.kind === 'file-env'));
  assert.ok(detectSources('const data = fs.readFileSync(p);').some((h) => h.kind === 'file-env'));
});

test('detectSources identifies IPC messages', () => {
  assert.ok(detectSources('ipcMain.handle("run", (e, msg) => msg);').some((h) => h.kind === 'ipc'));
  assert.ok(detectSources('const payload = event.data;').some((h) => h.kind === 'ipc'));
});

test('detectSources identifies JSON parsing sources', () => {
  assert.ok(detectSources('const body = JSON.parse(raw);').some((h) => h.kind === 'json-input'));
});

test('detectSources identifies network socket inputs', () => {
  assert.ok(detectSources('socket.on("data", (buf) => buf);').some((h) => h.kind === 'network-socket'));
  assert.ok(detectSources('const msg = conn.recv(1024);').some((h) => h.kind === 'network-socket'));
});

// --- Sink detection ---
test('detectSinks classifies SQL, command, HTML, JS, fs, deserialization, and memory sinks', () => {
  assert.ok(detectSinks('db.query(sql);').some((h) => h.context === 'sql'));
  assert.ok(detectSinks('exec(cmd);').some((h) => h.context === 'command'));
  assert.ok(detectSinks('el.innerHTML = x;').some((h) => h.context === 'html'));
  assert.ok(detectSinks('eval(code);').some((h) => h.context === 'js'));
  assert.ok(detectSinks('fs.writeFileSync(p, data);').some((h) => h.context === 'filesystem'));
  assert.ok(detectSinks('pickle.loads(raw);').some((h) => h.context === 'deserialization'));
  assert.ok(detectSinks('csf_vsprintf(buf, fmt, ap);').some((h) => h.context === 'memory'));
});

test('inferSinkContext maps rule IDs cleanly', () => {
  assert.equal(inferSinkContext({ ruleId: 'INJ-001', category: 'injection' }), 'sql');
  assert.equal(inferSinkContext({ ruleId: 'INJ-003', category: 'injection' }), 'command');
  assert.equal(inferSinkContext({ ruleId: 'INJ-008', category: 'injection' }), 'html');
  assert.equal(inferSinkContext({ ruleId: 'FS-001', category: 'filesystem' }), 'filesystem');
});

test('isParameterizedSqlQuery recognizes safe bound queries and rejects interpolation', () => {
  assert.equal(isParameterizedSqlQuery('db.query("SELECT * FROM users WHERE id = $1", [userId]);'), true);
  assert.equal(isParameterizedSqlQuery('cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))'), true);
  assert.equal(isParameterizedSqlQuery('db.query(`SELECT * FROM users WHERE id = ${userId}`);'), false);
});

// --- Context-sensitive sanitizer validation ---
test('validateSanitizer accepts context-matching verified sanitizer', () => {
  const res = validateSanitizer('parseInt(req.query.id, 10)', 'sql');
  assert.equal(res.status, 'effective');
  assert.equal(res.name, 'parseInt');
});

test('validateSanitizer rejects wrong-context sanitizer (htmlspecialchars for SQL)', () => {
  const res = validateSanitizer('htmlspecialchars($input)', 'sql');
  assert.equal(res.status, 'wrong-context');
  assert.equal(res.name, 'htmlspecialchars');
});

test('validateSanitizer NEVER blindly trusts custom name-only sanitize/escape/validate helpers', () => {
  const res1 = validateSanitizer('sanitizeInput(user)', 'sql');
  const res2 = validateSanitizer('customEscape(user)', 'command');
  const res3 = validateSanitizer('validatePayload(user)', 'html');
  assert.equal(res1.status, 'unverified-name-only');
  assert.equal(res2.status, 'unverified-name-only');
  assert.equal(res3.status, 'unverified-name-only');
});

// --- Propagation ---
test('propagateTaint tracks multi-hop assignments and object properties', () => {
  const lines = [
    'const raw = req.query.user;',
    'const payload = {};',
    'payload.name = raw.trim();',
    'const sql = `SELECT * FROM users WHERE name = ${payload.name}`;',
    'db.query(sql);',
  ];
  const map = propagateTaint(lines, { sinkContext: 'sql' });
  const ref = findPropagatedTaint('db.query(sql);', map);
  assert.ok(ref);
  assert.equal(ref.sourceKind, 'http-request');
  assert.ok(ref.steps.length >= 3);
});

// --- Flow formatting & cross-file end-to-end ---
test('formatTaintFlow renders expected structured verification output', () => {
  const finding = { ruleId: 'INJ-001', category: 'injection', file: 'src/db/users.js', line: 10 };
  const flow = buildTaintFlow(
    finding,
    { codeLines: new Array(9).fill('').concat(['db.query(`SELECT * FROM u WHERE id = ${id}`);']) },
    { callerFile: 'src/routes/user.js', callerLine: 18, callerSource: 'req.query.id', chain: ['getUser(id)', 'executeQuery(id)'] },
  );
  const verdict = verifyTaintFlow(flow);
  const text = formatTaintFlow(finding, flow, verdict);
  assert.match(text, /SINKHOUND — TAINT VERIFICATION/);
  assert.match(text, /SOURCE:/);
  assert.match(text, /PROPAGATION:/);
  assert.match(text, /SINK:/);
  assert.match(text, /LIKELY_EXPLOITABLE/);
});

test('scanner attaches verification.taint with cross-file flow end to end', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-tv-xfile-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, 'users.js'),
      [
        'export function executeQuery(db, username) {',
        '  return db.query(`SELECT * FROM users WHERE name = ${username}`);',
        '}',
      ].join('\n'),
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpDir, 'route.js'),
      [
        'import { executeQuery } from "./users.js";',
        'export function getUser(req, db) {',
        '  const username = req.query.username;',
        '  return executeQuery(db, username);',
        '}',
      ].join('\n'),
      'utf8',
    );
    const report = scan(tmpDir, { useGitignore: false });
    const sqli = report.findings.find((f) => f.ruleId === 'INJ-001');
    assert.ok(sqli);
    assert.equal(sqli.verification.taint.verdict, 'LIKELY_EXPLOITABLE');
    assert.equal(sqli.verification.taint.flow.crossFile, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// --- Required name-only sanitizer verdict test ---
test('unverified name-only sanitizer produces NEEDS_REVIEW, never PROTECTED', () => {
  const flow = buildTaintFlow(
    { ruleId: 'INJ-001', category: 'injection', file: 'a.js', line: 3 },
    {
      codeLines: [
        'const username = req.query.name;',
        'const clean = sanitizeCustom(username);',
        'db.query(`SELECT * FROM t WHERE n = ${clean}`);',
      ],
    },
  );
  const verdict = verifyTaintFlow(flow);
  assert.equal(verdict.verdict, 'NEEDS_REVIEW');
  assert.notEqual(verdict.verdict, 'PROTECTED');
});

test('wrong-context sanitizer still yields LIKELY_EXPLOITABLE for SQL sink', () => {
  const flow = buildTaintFlow(
    { ruleId: 'INJ-001', category: 'injection', file: 'a.js', line: 3 },
    {
      codeLines: [
        'const username = req.query.name;',
        'const esc = htmlspecialchars(username);',
        'db.query(`SELECT * FROM t WHERE n = ${esc}`);',
      ],
    },
  );
  const verdict = verifyTaintFlow(flow);
  assert.equal(verdict.verdict, 'LIKELY_EXPLOITABLE');
});

// --- 5 Required Tor Browser / Edge-Case Regression Tests ---
test('regression: csf_vsprintf with no invocation is LIKELY_FALSE_POSITIVE', () => {
  const flow = buildTaintFlow(
    { ruleId: 'CPP-001', category: 'memory', file: 'csf.c', line: 1 },
    { codeLines: ['  title: "csf_vsprintf",'] },
  );
  const verdict = verifyTaintFlow(flow, { isInvocation: false });
  assert.equal(verdict.verdict, 'LIKELY_FALSE_POSITIVE');
});

test('regression: Android DRM provisioning with platform guard is UNKNOWN', () => {
  const flow = buildTaintFlow(
    { ruleId: 'MOB-001', category: 'platform', file: 'drm.cpp', line: 2 },
    { codeLines: ['#ifdef ANDROID', 'provisionDrm();', '#endif'] },
  );
  const verdict = verifyTaintFlow(flow, { platformGuard: '#ifdef ANDROID (line 1)' });
  assert.equal(verdict.verdict, 'UNKNOWN');
});

test('regression: untrusted input reaching SQL execution detects taint flow (LIKELY_EXPLOITABLE)', () => {
  const flow = buildTaintFlow(
    { ruleId: 'INJ-001', category: 'injection', file: 'app.js', line: 2 },
    {
      codeLines: [
        'const id = req.query.id;',
        'db.query(`SELECT * FROM accounts WHERE id = ${id}`);',
      ],
    },
  );
  assert.equal(flow.hasFlow, true);
  assert.equal(verifyTaintFlow(flow).verdict, 'LIKELY_EXPLOITABLE');
});

test('regression: proper parameterized SQL query yields PROTECTED', () => {
  const flow = buildTaintFlow(
    { ruleId: 'INJ-001', category: 'injection', file: 'safe.js', line: 2 },
    {
      codeLines: [
        'const id = req.query.id;',
        'db.query("SELECT * FROM accounts WHERE id = $1", [id]);',
      ],
    },
  );
  assert.equal(flow.parameterizedSql, true);
  assert.equal(verifyTaintFlow(flow).verdict, 'PROTECTED');
});

test('regression: unresolved dynamic function call yields UNKNOWN', () => {
  const flow = buildTaintFlow(
    { ruleId: 'INJ-005', category: 'injection', file: 'dyn.js', line: 1 },
    { codeLines: ['globalThis[handlerName](data);'] },
  );
  const verdict = verifyTaintFlow(flow, { reachabilityStatus: 'UNKNOWN' });
  assert.equal(verdict.verdict, 'UNKNOWN');
});
