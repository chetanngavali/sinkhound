import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  buildCallGraph,
  analyzeReachability,
  getReachabilityForFinding,
  formatCallPath,
  verifyFinding,
  scan,
} from '../src/index.js';

function makeFile(dir, relPath, content, language = 'javascript') {
  const fullPath = path.join(dir, relPath);
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  fs.writeFileSync(fullPath, content, 'utf8');
  return { path: fullPath, relativePath: relPath.replace(/\\/g, '/'), language, content };
}

function findNode(graph, relPath, fnName) {
  for (const node of graph.nodes.values()) {
    if (node.file === relPath && node.name === fnName) return node;
  }
  return null;
}

test('callgraph indexes direct same-file call edges', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-1-'));
  try {
    const f = makeFile(tmpDir, 'app.js', [
      'function helper() { return 1; }',
      'function main() { return helper(); }',
    ].join('\n'));
    const graph = buildCallGraph([f]);
    const helper = findNode(graph, 'app.js', 'helper');
    const main = findNode(graph, 'app.js', 'main');
    assert.ok(helper && main);
    assert.equal(helper.callers.length, 1);
    assert.equal(helper.callers[0].name, 'main');
    assert.equal(helper.callers[0].crossFile, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('callgraph resolves ES module named import cross-file callers', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-2-'));
  try {
    const db = makeFile(tmpDir, 'db.js', 'export function queryDb(x) { return x; }\n');
    const api = makeFile(tmpDir, 'api.js', [
      'import { queryDb } from "./db.js";',
      'export function handle() { return queryDb(1); }',
    ].join('\n'));
    const graph = buildCallGraph([db, api]);
    const node = findNode(graph, 'db.js', 'queryDb');
    assert.equal(node.callers.length, 1);
    assert.equal(node.callers[0].file, 'api.js');
    assert.equal(node.callers[0].crossFile, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('callgraph resolves ES module default import cross-file callers', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-3-'));
  try {
    const mod = makeFile(tmpDir, 'mod.js', 'export default function runTask() { return true; }\n');
    const idx = makeFile(tmpDir, 'index.js', [
      'import runTask from "./mod.js";',
      'export function main() { return runTask(); }',
    ].join('\n'));
    const graph = buildCallGraph([mod, idx]);
    const target = findNode(graph, 'mod.js', 'runTask');
    assert.equal(target.callers.length, 1);
    assert.equal(target.callers[0].name, 'main');
    assert.equal(target.callers[0].crossFile, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('callgraph follows ES module named re-exports', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-4-'));
  try {
    const core = makeFile(tmpDir, 'core.js', 'export function sink(v) { return v; }\n');
    const barrel = makeFile(tmpDir, 'barrel.js', 'export { sink } from "./core.js";\n');
    const entry = makeFile(tmpDir, 'entry.js', [
      'import { sink } from "./barrel.js";',
      'export function main() { return sink(42); }',
    ].join('\n'));
    const graph = buildCallGraph([core, barrel, entry]);
    const target = findNode(graph, 'core.js', 'sink');
    assert.equal(target.callers.length, 1);
    assert.equal(target.callers[0].file, 'entry.js');
    assert.equal(target.callers[0].crossFile, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('callgraph follows ES module wildcard re-exports', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-5-'));
  try {
    const core = makeFile(tmpDir, 'core.js', 'export function wild(v) { return v; }\n');
    const barrel = makeFile(tmpDir, 'barrel.js', 'export * from "./core.js";\n');
    const entry = makeFile(tmpDir, 'entry.js', [
      'import { wild } from "./barrel.js";',
      'export function main() { return wild(1); }',
    ].join('\n'));
    const graph = buildCallGraph([core, barrel, entry]);
    const target = findNode(graph, 'core.js', 'wild');
    assert.equal(target.callers.length, 1);
    assert.equal(target.callers[0].file, 'entry.js');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('callgraph resolves CommonJS require() and module.exports', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-6-'));
  try {
    const lib = makeFile(tmpDir, 'lib.js', [
      'function execCmd(c) { return c; }',
      'module.exports = { execCmd };',
    ].join('\n'));
    const caller = makeFile(tmpDir, 'caller.js', [
      'const { execCmd } = require("./lib.js");',
      'function main() { return execCmd("ls"); }',
      'module.exports = { main };',
    ].join('\n'));
    const graph = buildCallGraph([lib, caller]);
    const target = findNode(graph, 'lib.js', 'execCmd');
    assert.equal(target.callers.length, 1);
    assert.equal(target.callers[0].file, 'caller.js');
    assert.equal(target.callers[0].crossFile, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('callgraph aggregates multiple callers across different files', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-7-'));
  try {
    const shared = makeFile(tmpDir, 'shared.js', 'export function danger() { return 0; }\n');
    const a = makeFile(tmpDir, 'a.js', 'import { danger } from "./shared.js";\nexport function fa() { return danger(); }\n');
    const b = makeFile(tmpDir, 'b.js', 'import { danger } from "./shared.js";\nexport function fb() { return danger(); }\n');
    const graph = buildCallGraph([shared, a, b]);
    const target = findNode(graph, 'shared.js', 'danger');
    assert.equal(target.callers.length, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('reachability marks exported functions as REACHABLE entry points', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-8-'));
  try {
    const f = makeFile(tmpDir, 'api.js', 'export function publicFn() { return 1; }\n');
    const reach = analyzeReachability(buildCallGraph([f]));
    const node = findNode(reach.callGraph, 'api.js', 'publicFn');
    assert.equal(reach.byNodeId.get(node.id).status, 'REACHABLE');
    assert.equal(reach.byNodeId.get(node.id).isExported, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('reachability traces multi-hop call path from main() and formats tree', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-9-'));
  try {
    const f = makeFile(tmpDir, 'main.c', [
      'int vulnerable_copy(char *s) {',
      '  return 0;',
      '}',
      'int process_request(char *s) {',
      '  return vulnerable_copy(s);',
      '}',
      'int main() {',
      '  return process_request("hi");',
      '}',
    ].join('\n'), 'c');
    const reach = analyzeReachability(buildCallGraph([f]));
    const target = findNode(reach.callGraph, 'main.c', 'vulnerable_copy');
    const info = reach.byNodeId.get(target.id);
    assert.equal(info.status, 'REACHABLE');
    assert.deepEqual(info.callPath, ['main', 'process_request', 'vulnerable_copy']);
    assert.match(formatCallPath(info.callPath), /main\(\)/);
    assert.match(formatCallPath(info.callPath), /vulnerable_copy\(\)/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('reachability marks strictly unreferenced internal function without dynamic dispatch as UNREACHABLE', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-10-'));
  try {
    const f = makeFile(tmpDir, 'plain.js', [
      'function deadHelper() { return 42; }',
      'export function main() { return 1; }',
    ].join('\n'));
    const reach = analyzeReachability(buildCallGraph([f]));
    const node = findNode(reach.callGraph, 'plain.js', 'deadHelper');
    assert.equal(reach.byNodeId.get(node.id).status, 'UNREACHABLE');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('reachability handles recursive and mutually recursive call chains safely', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-11-'));
  try {
    const f = makeFile(tmpDir, 'rec.js', [
      'function alpha(n) { return n > 0 ? beta(n - 1) : 0; }',
      'function beta(n) { return alpha(n - 1); }',
      'function selfRec(n) { return n > 0 ? selfRec(n - 1) : 0; }',
      'export function main() { return alpha(3) + selfRec(2); }',
    ].join('\n'));
    const reach = analyzeReachability(buildCallGraph([f]));
    assert.equal(reach.byNodeId.get(findNode(reach.callGraph, 'rec.js', 'alpha').id).status, 'REACHABLE');
    assert.equal(reach.byNodeId.get(findNode(reach.callGraph, 'rec.js', 'beta').id).status, 'REACHABLE');
    assert.equal(reach.byNodeId.get(findNode(reach.callGraph, 'rec.js', 'selfRec').id).status, 'REACHABLE');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('dynamic import() forces UNKNOWN instead of UNREACHABLE', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-12-'));
  try {
    const f = makeFile(tmpDir, 'dyn.js', [
      'function maybePlugin() { return 1; }',
      'export async function load(name) { return import(name); }',
    ].join('\n'));
    const reach = analyzeReachability(buildCallGraph([f]));
    const info = reach.byNodeId.get(findNode(reach.callGraph, 'dyn.js', 'maybePlugin').id);
    assert.equal(info.status, 'UNKNOWN');
    assert.ok(info.uncertaintyReasons.includes('dynamic-import'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('reflection forces UNKNOWN instead of UNREACHABLE', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-13-'));
  try {
    const f = makeFile(tmpDir, 'ref.js', [
      'function secretHandler() { return 1; }',
      'export function dispatch(name) { return globalThis[name](); }',
    ].join('\n'));
    const reach = analyzeReachability(buildCallGraph([f]));
    const info = reach.byNodeId.get(findNode(reach.callGraph, 'ref.js', 'secretHandler').id);
    assert.equal(info.status, 'UNKNOWN');
    assert.ok(info.uncertaintyReasons.includes('dynamic-property-call'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('callback reference forces UNKNOWN instead of UNREACHABLE', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-14-'));
  try {
    const f = makeFile(tmpDir, 'cb.js', [
      'function onTick() { return 1; }',
      'setTimeout(onTick, 100);',
    ].join('\n'));
    const reach = analyzeReachability(buildCallGraph([f]));
    const info = reach.byNodeId.get(findNode(reach.callGraph, 'cb.js', 'onTick').id);
    assert.equal(info.status, 'UNKNOWN');
    assert.ok(info.uncertaintyReasons.includes('callback-reference'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('function pointers and virtual methods preserve UNKNOWN uncertainty', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-15-'));
  try {
    const f = makeFile(tmpDir, 'fp.cpp', [
      'void targetImpl() { }',
      'void invoke(void (*cb)()) { (*cb)(); }',
    ].join('\n'), 'cpp');
    const reach = analyzeReachability(buildCallGraph([f]));
    const info = reach.byNodeId.get(findNode(reach.callGraph, 'fp.cpp', 'targetImpl').id);
    assert.equal(info.status, 'UNKNOWN');
    assert.ok(info.uncertaintyReasons.includes('function-pointer'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('verifier preserves needs-review for reachable-only findings and scanner emits callGraph/reachability stats', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-cg-16-'));
  try {
    makeFile(tmpDir, 'entry.js', [
      'import { runEval } from "./worker.js";',
      'export function main(code) { return runEval(code); }',
    ].join('\n'));
    makeFile(tmpDir, 'worker.js', [
      'export function runEval(code) {',
      '  return eval(code);',
      '}',
    ].join('\n'));

    const report = scan(tmpDir, { useGitignore: false });
    assert.ok(report.stats.callGraph.totalFunctions >= 2);
    assert.ok(report.stats.callGraph.crossFileEdges >= 1);
    assert.ok(report.stats.reachability.reachable >= 2);

    const ev = report.findings.find((f) => f.ruleId === 'INJ-005');
    assert.ok(ev);
    assert.equal(ev.verification.reachability.status, 'REACHABLE');
    assert.equal(ev.verification.reachability.crossFile, true);
    assert.ok(ev.verification.evidence.some((e) => e.signal === 'reachable-call-path' && e.impact === 0));

    // Reachable alone on a medium-confidence untainted finding must NOT auto-confirm
    const v = verifyFinding(
      { line: 2, match: 'x()', confidence: 'medium', severity: 'medium', language: 'javascript' },
      { codeLines: ['function f() {', '  x();', '}'], rawLines: ['function f() {', '  x();', '}'] },
      { status: 'REACHABLE', callers: 1, crossFileCallers: 1, crossFile: true, callPath: ['main', 'f'], uncertaintyReasons: [], reason: 'Reachable' },
    );
    assert.notEqual(v.verdict, 'confirmed');
    assert.equal(v.verdict, 'needs-review');

    // Direct lookup helper works
    const info = getReachabilityForFinding(ev, analyzeReachability(buildCallGraph([
      {
        path: ev.absolutePath,
        relativePath: ev.file,
        language: ev.language,
        content: fs.readFileSync(ev.absolutePath, 'utf8'),
      },
    ])));
    assert.equal(info.status, 'REACHABLE');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
