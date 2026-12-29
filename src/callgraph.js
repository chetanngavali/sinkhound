/**
 * Zero-dependency project-wide call graph indexer for Sinkhound v2.0.
 *
 * Indexes function definitions, ES module / CommonJS import & re-export links,
 * direct call sites, and dynamic-dispatch uncertainty indicators across files.
 */

import path from 'node:path';
import { analyzeFileContext } from './analyzer.js';

const RESOLVE_EXTS = [
  '',
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.mts',
  '.cts',
  '.jsx',
  '.tsx',
  '/index.js',
  '/index.mjs',
  '/index.ts',
];

const JS_TS_LANGS = new Set(['javascript', 'typescript']);
const SUPPORTED_LANGS = new Set([
  'javascript',
  'typescript',
  'python',
  'go',
  'c',
  'cpp',
  'java',
  'php',
  'rust',
]);

const KEYWORDS = new Set([
  'if', 'else', 'for', 'while', 'do', 'switch', 'case', 'catch', 'finally',
  'return', 'throw', 'new', 'typeof', 'instanceof', 'delete', 'void', 'await',
  'async', 'function', 'class', 'import', 'export', 'from', 'super', 'this',
  'try', 'with', 'yield', 'def', 'elif', 'except', 'lambda', 'func', 'defer',
  'sizeof', 'alignof', 'decltype', 'match', 'loop', 'fn', 'let', 'const', 'var',
]);

const ENTRY_POINT_NAMES = new Set([
  'main', 'run', 'start', 'init', 'bootstrap', 'handler', 'default',
  '__main__', 'app', 'cli', 'runCli',
]);

const DYNAMIC_DISPATCH_PATTERNS = [
  { kind: 'dynamic-import', re: /\bimport\s*\(\s*[^'"\s)]|\bimport\s*\(/ },
  { kind: 'reflection', re: /\b(?:Reflect\.\w+|getattr\s*\(|setattr\s*\(|call_user_func|getMethod\s*\(|Class\.forName|reflect\.ValueOf)/ },
  { kind: 'dynamic-property-call', re: /\b(?:globalThis|window|this|self|obj|handlers|registry|plugins)\s*\[[^\]]+\]\s*\(/ },
  { kind: 'eval-dispatch', re: /(?<![.\w$])(?:eval|Function)\s*\(/ },
  { kind: 'function-pointer', re: /\(\s*\*\s*[a-zA-Z_]\w*\s*\)\s*\(/ },
  { kind: 'virtual-method', re: /\b(?:virtual\s+[a-zA-Z_][\w:*&<>\s]*\s+[a-zA-Z_]\w*\s*\(|override\b)/ },
  { kind: 'plugin-registration', re: /\b(?:registerPlugin|registerHandler|registerCommand|addPlugin|plugin\.register|app\.use)\s*\(/ },
];

const FRAMEWORK_ENTRY_PATTERNS = [
  /\b(?:app|router|server|fastify|koa)\.(?:get|post|put|patch|delete|all|use|route)\s*\(/,
  /@(?:app|router|bp)\.(?:route|get|post|put|delete)\s*\(/,
  /\bhttp\.HandleFunc\s*\(/,
  /\b(?:addEventListener|\.on|\.once)\s*\(/,
  /if\s+__name__\s*==\s*['"]__main__['"]/,
];

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function findMatchingBrace(codeLines, startLineIdx) {
  let depth = 0;
  let started = false;
  for (let i = startLineIdx; i < codeLines.length; i += 1) {
    const line = codeLines[i];
    for (let j = 0; j < line.length; j += 1) {
      const ch = line[j];
      if (ch === '{') {
        depth += 1;
        started = true;
      } else if (ch === '}') {
        depth -= 1;
        if (started && depth === 0) return i;
      }
    }
  }
  return Math.min(codeLines.length - 1, startLineIdx + 60);
}

function findPythonBlockEnd(codeLines, startLineIdx) {
  const header = codeLines[startLineIdx] || '';
  const baseIndent = (header.match(/^\s*/) || [''])[0].length;
  let end = startLineIdx;
  for (let i = startLineIdx + 1; i < codeLines.length; i += 1) {
    const line = codeLines[i];
    if (!line.trim()) continue;
    const indent = (line.match(/^\s*/) || [''])[0].length;
    if (indent <= baseIndent) break;
    end = i;
  }
  return end;
}

function extractFunctions(codeLines, language) {
  const fns = [];
  const jsFnRe = /^\s*(export\s+)?(default\s+)?(?:async\s+)?function\s*\*?\s*([a-zA-Z_$][\w$]*)?\s*\(([^)]*)\)/;
  const jsArrowRe = /^\s*(export\s+)?(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\(([^)]*)\)|([a-zA-Z_$][\w$]*))\s*=>/;
  const cjsExportFnRe = /^\s*(?:module\.)?exports\.([a-zA-Z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\s*\(([^)]*)\)|\(([^)]*)\)\s*=>)/;
  const pyDefRe = /^\s*(?:async\s+)?def\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)/;
  const goFuncRe = /^\s*func\s+(?:\([^)]+\)\s*)?([a-zA-Z_]\w*)\s*\(([^)]*)\)/;
  const cFuncRe = /^\s*(?:static\s+|inline\s+|extern\s+|virtual\s+)*(?:const\s+)?(?:unsigned\s+)?(?:void|int|char|bool|long|short|float|double|size_t|ssize_t|[A-Z][\w:]*)\s*\*?\s*([a-zA-Z_]\w*)\s*\(([^;)]*)\)\s*(?:\{|$)/;
  const phpFnRe = /^\s*(?:public|private|protected|static|\s)*function\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)/;
  const rustFnRe = /^\s*(?:pub\s+)?(?:async\s+)?fn\s+([a-zA-Z_]\w*)\s*\(([^)]*)\)/;

  for (let i = 0; i < codeLines.length; i += 1) {
    const line = codeLines[i];
    if (!line.trim()) continue;

    if (JS_TS_LANGS.has(language)) {
      let m = jsFnRe.exec(line);
      if (m) {
        const isExported = Boolean(m[1]);
        const isDefault = Boolean(m[2]);
        const name = m[3] || (isDefault ? 'default' : null);
        if (!name || KEYWORDS.has(name)) continue;
        const endLineIdx = findMatchingBrace(codeLines, i);
        fns.push({
          name,
          isExported,
          isDefault,
          startLine: i + 1,
          endLine: endLineIdx + 1,
          bodyLines: codeLines.slice(i, endLineIdx + 1),
        });
        continue;
      }

      m = jsArrowRe.exec(line);
      if (m) {
        const name = m[2];
        if (!name || KEYWORDS.has(name)) continue;
        const endLineIdx = line.includes('{') ? findMatchingBrace(codeLines, i) : i;
        fns.push({
          name,
          isExported: Boolean(m[1]),
          isDefault: false,
          startLine: i + 1,
          endLine: endLineIdx + 1,
          bodyLines: codeLines.slice(i, endLineIdx + 1),
        });
        continue;
      }

      m = cjsExportFnRe.exec(line);
      if (m) {
        const name = m[1];
        const endLineIdx = line.includes('{') ? findMatchingBrace(codeLines, i) : i;
        fns.push({
          name,
          isExported: true,
          isDefault: false,
          startLine: i + 1,
          endLine: endLineIdx + 1,
          bodyLines: codeLines.slice(i, endLineIdx + 1),
        });
      }
      continue;
    }

    if (language === 'python') {
      const m = pyDefRe.exec(line);
      if (m && m[1] && !KEYWORDS.has(m[1])) {
        const endLineIdx = findPythonBlockEnd(codeLines, i);
        fns.push({
          name: m[1],
          isExported: !m[1].startsWith('_'),
          isDefault: false,
          startLine: i + 1,
          endLine: endLineIdx + 1,
          bodyLines: codeLines.slice(i, endLineIdx + 1),
        });
      }
      continue;
    }

    const langRe = language === 'go'
      ? goFuncRe
      : language === 'php'
        ? phpFnRe
        : language === 'rust'
          ? rustFnRe
          : (language === 'c' || language === 'cpp' || language === 'java')
            ? cFuncRe
            : null;

    if (langRe) {
      const m = langRe.exec(line);
      if (m && m[1] && !KEYWORDS.has(m[1])) {
        const endLineIdx = line.includes('{') || (codeLines[i + 1] || '').trim().startsWith('{')
          ? findMatchingBrace(codeLines, i)
          : i;
        const isExported = language === 'go'
          ? /^[A-Z]/.test(m[1])
          : language === 'rust'
            ? /^\s*pub\b/.test(line)
            : false;
        fns.push({
          name: m[1],
          isExported,
          isDefault: false,
          startLine: i + 1,
          endLine: endLineIdx + 1,
          bodyLines: codeLines.slice(i, endLineIdx + 1),
        });
      }
    }
  }

  // Mark CommonJS module.exports = { foo } / module.exports = foo
  if (JS_TS_LANGS.has(language)) {
    const objRe = /^\s*module\.exports\s*=\s*\{([^}]+)\}/;
    const defRe = /^\s*module\.exports\s*=\s*([a-zA-Z_$][\w$]*)\s*;?/;
    const namedExportListRe = /^\s*export\s+\{([^}]+)\}\s*;?\s*$/;

    for (const line of codeLines) {
      let m = objRe.exec(line);
      if (m) {
        for (const part of m[1].split(',')) {
          const cleaned = part.trim();
          if (!cleaned) continue;
          const [expName, localName] = cleaned.split(/\s*:\s*/);
          const fn = fns.find((f) => f.name === (localName || expName).trim());
          if (fn) {
            fn.isExported = true;
            if (expName.trim() !== fn.name) fn.exportedAs = expName.trim();
          }
        }
        continue;
      }
      m = defRe.exec(line);
      if (m) {
        const fn = fns.find((f) => f.name === m[1]);
        if (fn) {
          fn.isExported = true;
          fn.isDefault = true;
        }
        continue;
      }
      m = namedExportListRe.exec(line);
      if (m) {
        for (const part of m[1].split(',')) {
          const cleaned = part.trim();
          if (!cleaned) continue;
          const [localName, expName] = cleaned.split(/\s+as\s+/);
          const fn = fns.find((f) => f.name === localName.trim());
          if (fn) {
            fn.isExported = true;
            if (expName && expName.trim() !== fn.name) fn.exportedAs = expName.trim();
          }
        }
      }
    }
  }

  return fns;
}

function extractImportsAndReexports(codeLines, language) {
  const imports = [];
  const reexports = [];
  if (!JS_TS_LANGS.has(language)) return { imports, reexports };

  const namedRe = /^\s*import\s+\{([^}]+)\}\s+from\s+['"]([^'"]+)['"]/;
  const defaultRe = /^\s*import\s+([a-zA-Z_$][\w$]*)\s+from\s+['"]([^'"]+)['"]/;
  const mixedRe = /^\s*import\s+([a-zA-Z_$][\w$]*)\s*,\s*\{([^}]+)\}\s+from\s+['"]([^'"]+)['"]/;
  const nsRe = /^\s*import\s+\*\s+as\s+([a-zA-Z_$][\w$]*)\s+from\s+['"]([^'"]+)['"]/;
  const cjsNamedRe = /^\s*(?:const|let|var)\s+\{([^}]+)\}\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/;
  const cjsDefaultRe = /^\s*(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/;
  const reexportNamedRe = /^\s*export\s+\{([^}]+)\}\s+from\s+['"]([^'"]+)['"]/;
  const reexportAllRe = /^\s*export\s+\*\s+from\s+['"]([^'"]+)['"]/;

  for (const line of codeLines) {
    let m = reexportAllRe.exec(line);
    if (m && m[1].startsWith('.')) {
      reexports.push({ exportedName: '*', sourceName: '*', specifier: m[1] });
      continue;
    }

    m = reexportNamedRe.exec(line);
    if (m && m[2].startsWith('.')) {
      for (const part of m[1].split(',')) {
        const cleaned = part.trim();
        if (!cleaned) continue;
        const [orig, alias] = cleaned.split(/\s+as\s+/);
        reexports.push({
          sourceName: orig.trim(),
          exportedName: (alias || orig).trim(),
          specifier: m[2],
        });
      }
      continue;
    }

    m = nsRe.exec(line);
    if (m && m[2].startsWith('.')) {
      imports.push({ localName: m[1], importedName: '*', specifier: m[2], isNamespace: true });
      continue;
    }

    m = mixedRe.exec(line);
    if (m && m[3].startsWith('.')) {
      imports.push({ localName: m[1], importedName: 'default', specifier: m[3] });
      for (const part of m[2].split(',')) {
        const cleaned = part.trim();
        if (!cleaned) continue;
        const [orig, alias] = cleaned.split(/\s+as\s+/);
        imports.push({ localName: (alias || orig).trim(), importedName: orig.trim(), specifier: m[3] });
      }
      continue;
    }

    m = namedRe.exec(line);
    if (m && m[2].startsWith('.')) {
      for (const part of m[1].split(',')) {
        const cleaned = part.trim();
        if (!cleaned) continue;
        const [orig, alias] = cleaned.split(/\s+as\s+/);
        imports.push({ localName: (alias || orig).trim(), importedName: orig.trim(), specifier: m[2] });
      }
      continue;
    }

    m = defaultRe.exec(line);
    if (m && m[2].startsWith('.')) {
      imports.push({ localName: m[1], importedName: 'default', specifier: m[2] });
      continue;
    }

    m = cjsNamedRe.exec(line);
    if (m && m[2].startsWith('.')) {
      for (const part of m[1].split(',')) {
        const cleaned = part.trim();
        if (!cleaned) continue;
        const [orig, alias] = cleaned.split(/\s*:\s*/);
        imports.push({ localName: (alias || orig).trim(), importedName: orig.trim(), specifier: m[2] });
      }
      continue;
    }

    m = cjsDefaultRe.exec(line);
    if (m && m[2].startsWith('.')) {
      imports.push({ localName: m[1], importedName: 'default', specifier: m[2] });
    }
  }

  return { imports, reexports };
}

function resolveImportPath(fromPath, specifier, fileMap) {
  const base = path.resolve(path.dirname(fromPath), specifier);
  for (const ext of RESOLVE_EXTS) {
    const candidate = path.normalize(base + ext);
    if (fileMap.has(candidate)) return candidate;
  }
  return null;
}

function detectFileUncertainty(codeLines) {
  const reasons = new Set();
  for (const line of codeLines) {
    for (const p of DYNAMIC_DISPATCH_PATTERNS) {
      if (p.re.test(line)) reasons.add(p.kind);
    }
  }
  return [...reasons];
}

function extractCallSites(lines, skipHeader) {
  const calls = [];
  const callRe = /(?<![.\w$])([a-zA-Z_$][\w$]*)\s*\(/g;
  const nsCallRe = /\b([a-zA-Z_$][\w$]*)\.([a-zA-Z_$][\w$]*)\s*\(/g;

  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    if (skipHeader && i === 0) {
      const braceIdx = line.indexOf('{');
      const arrowIdx = line.indexOf('=>');
      if (braceIdx !== -1) {
        line = line.slice(braceIdx + 1);
      } else if (arrowIdx !== -1) {
        line = line.slice(arrowIdx + 2);
      } else {
        continue;
      }
    } else if (/^\s*(?:import|export)\b/.test(line)) {
      continue;
    }

    callRe.lastIndex = 0;
    nsCallRe.lastIndex = 0;
    let m;
    while ((m = callRe.exec(line)) !== null) {
      const name = m[1];
      if (!KEYWORDS.has(name)) {
        calls.push({ name, namespace: null, lineOffset: i });
      }
    }
    while ((m = nsCallRe.exec(line)) !== null) {
      const ns = m[1];
      const name = m[2];
      if (!KEYWORDS.has(name)) {
        calls.push({ name, namespace: ns, lineOffset: i });
      }
    }
  }
  return calls;
}

/**
 * Resolve an exported symbol from `targetPath`, following re-exports with cycle protection.
 */
function resolveExportedNode(targetPath, exportName, fileMap, exportIndex, visited = new Set()) {
  const key = `${targetPath}::${exportName}`;
  if (visited.has(key)) return null;
  visited.add(key);

  const localMap = exportIndex.get(targetPath);
  if (localMap && localMap.has(exportName)) {
    return localMap.get(exportName);
  }

  const entry = fileMap.get(targetPath);
  if (!entry) return null;

  for (const re of entry.reexports) {
    if (re.exportedName !== exportName && re.exportedName !== '*') continue;
    const nextPath = resolveImportPath(targetPath, re.specifier, fileMap);
    if (!nextPath) continue;
    const nextName = re.exportedName === '*' ? exportName : re.sourceName;
    const resolved = resolveExportedNode(nextPath, nextName, fileMap, exportIndex, visited);
    if (resolved) return resolved;
  }

  return null;
}

/**
 * Build a project-wide call graph across all loaded files.
 * @param {Array<{ path: string, relativePath: string, language: string, content: string }>} files
 */
export function buildCallGraph(files) {
  const nodes = new Map(); // nodeId -> node
  const byFile = new Map(); // normPath -> node[]
  const fileMap = new Map(); // normPath -> entry
  const exportIndex = new Map(); // normPath -> Map<exportName, nodeId>
  const localIndex = new Map(); // normPath -> Map<fnName, nodeId>
  const edges = []; // { from, to, line, crossFile }

  for (const file of files) {
    if (!SUPPORTED_LANGS.has(file.language)) continue;
    const normPath = path.normalize(file.path);
    const ctx = analyzeFileContext(file.content, file.language);
    const fns = extractFunctions(ctx.codeLines, file.language);
    const { imports, reexports } = extractImportsAndReexports(ctx.codeLines, file.language);
    const uncertaintyReasons = detectFileUncertainty(ctx.codeLines);
    const hasFrameworkEntry = FRAMEWORK_ENTRY_PATTERNS.some((re) => re.test(ctx.codeLines.join('\n')));

    const entry = {
      ...file,
      normPath,
      ctx,
      fns,
      imports,
      reexports,
      uncertaintyReasons,
      hasFrameworkEntry,
    };
    fileMap.set(normPath, entry);

    const fileNodes = [];
    const locMap = new Map();
    const expMap = new Map();

    for (const fn of fns) {
      const id = `${file.relativePath}::${fn.name}@${fn.startLine}`;
      const isEntryPoint = Boolean(
        fn.isExported ||
        ENTRY_POINT_NAMES.has(fn.name) ||
        (hasFrameworkEntry && !fn.name.startsWith('_')),
      );
      const node = {
        id,
        name: fn.name,
        file: file.relativePath,
        normPath,
        language: file.language,
        startLine: fn.startLine,
        endLine: fn.endLine,
        isExported: fn.isExported,
        isDefault: fn.isDefault,
        isEntryPoint,
        callers: [],
        callees: [],
        callbackRefs: [],
        uncertaintyReasons: [...uncertaintyReasons],
      };
      nodes.set(id, node);
      fileNodes.push(node);
      locMap.set(fn.name, id);
      if (fn.isExported) {
        expMap.set(fn.exportedAs || fn.name, id);
        if (fn.isDefault) expMap.set('default', id);
      }
    }

    byFile.set(normPath, fileNodes);
    localIndex.set(normPath, locMap);
    exportIndex.set(normPath, expMap);
  }

  function addEdge(fromId, toId, line, crossFile) {
    if (!fromId || !toId || fromId === toId) {
      // Allow self-recursion edges in callers/callees safely without infinite loops
      if (fromId !== toId) return;
    }
    const fromNode = nodes.get(fromId);
    const toNode = nodes.get(toId);
    if (!fromNode || !toNode) return;
    if (!fromNode.callees.some((e) => e.id === toId)) {
      fromNode.callees.push({ id: toId, name: toNode.name, file: toNode.file, line, crossFile });
    }
    if (!toNode.callers.some((e) => e.id === fromId)) {
      toNode.callers.push({ id: fromId, name: fromNode.name, file: fromNode.file, line, crossFile });
    }
    edges.push({ from: fromId, to: toId, line, crossFile });
  }

  // Detect callback references (e.g., setTimeout(fn), arr.map(fn), app.get('/x', fn))
  for (const entry of fileMap.values()) {
    const fileNodes = byFile.get(entry.normPath) || [];
    const joined = entry.ctx.codeLines.join('\n');
    for (const node of fileNodes) {
      const cbRe = new RegExp(`(?:,|\\()\\s*${escapeRegex(node.name)}\\s*(?:,|\\))`);
      const declPattern = new RegExp(`(?:function|def|func|fn)\\s+${escapeRegex(node.name)}\\s*\\(`);
      for (const line of entry.ctx.codeLines) {
        if (declPattern.test(line)) continue;
        if (cbRe.test(line) && !new RegExp(`\\b${escapeRegex(node.name)}\\s*\\(`).test(line)) {
          node.callbackRefs.push(line.trim().slice(0, 64));
          if (!node.uncertaintyReasons.includes('callback-reference')) {
            node.uncertaintyReasons.push('callback-reference');
          }
          break;
        }
      }
      // Also detect framework handler passing function by name
      if (entry.hasFrameworkEntry && new RegExp(`\\b(?:get|post|put|patch|delete|use|HandleFunc)\\s*\\([^)]*\\b${escapeRegex(node.name)}\\b`).test(joined)) {
        node.isEntryPoint = true;
      }
    }
  }

  // Resolve edges from every function body AND top-level module calls
  for (const entry of fileMap.values()) {
    const importMap = new Map(); // localName -> targetNodeId
    const nsImportMap = new Map(); // nsName -> targetNormPath

    for (const imp of entry.imports) {
      const targetPath = resolveImportPath(entry.normPath, imp.specifier, fileMap);
      if (!targetPath) continue;
      if (imp.isNamespace) {
        nsImportMap.set(imp.localName, targetPath);
        continue;
      }
      const targetId = resolveExportedNode(targetPath, imp.importedName, fileMap, exportIndex);
      if (targetId) {
        importMap.set(imp.localName, targetId);
      }
    }

    const locMap = localIndex.get(entry.normPath);
    const fileNodes = byFile.get(entry.normPath) || [];

    // Also inspect top-level calls (outside any function body) as module entry edges
    const inFnLine = new Set();
    for (const fn of entry.fns) {
      for (let ln = fn.startLine; ln <= fn.endLine; ln += 1) inFnLine.add(ln);
    }

    for (const fn of entry.fns) {
      const fromId = locMap.get(fn.name);
      if (!fromId) continue;
      const calls = extractCallSites(fn.bodyLines, true);
      for (const call of calls) {
        const callLine = fn.startLine + call.lineOffset;
        if (call.namespace && nsImportMap.has(call.namespace)) {
          const targetPath = nsImportMap.get(call.namespace);
          const targetId = resolveExportedNode(targetPath, call.name, fileMap, exportIndex);
          if (targetId) addEdge(fromId, targetId, callLine, true);
          continue;
        }
        if (importMap.has(call.name)) {
          addEdge(fromId, importMap.get(call.name), callLine, true);
          continue;
        }
        if (locMap.has(call.name)) {
          addEdge(fromId, locMap.get(call.name), callLine, false);
        }
      }
    }

    // Track top-level direct calls into local or imported functions
    const topCalls = extractCallSites(entry.ctx.codeLines, false);
    for (const call of topCalls) {
      const lineNum = call.lineOffset + 1;
      if (inFnLine.has(lineNum)) continue;
      let targetId = null;
      if (call.namespace && nsImportMap.has(call.namespace)) {
        targetId = resolveExportedNode(nsImportMap.get(call.namespace), call.name, fileMap, exportIndex);
      } else if (importMap.has(call.name)) {
        targetId = importMap.get(call.name);
      } else if (locMap.has(call.name)) {
        targetId = locMap.get(call.name);
      }
      if (targetId) {
        const targetNode = nodes.get(targetId);
        if (targetNode) {
          targetNode.isEntryPoint = true;
          targetNode.calledAtTopLevel = true;
        }
      }
    }
  }

  return {
    nodes,
    byFile,
    edges,
    fileMap,
    stats: {
      totalFunctions: nodes.size,
      totalEdges: edges.length,
      crossFileEdges: edges.filter((e) => e.crossFile).length,
      entryPoints: [...nodes.values()].filter((n) => n.isEntryPoint).length,
    },
  };
}
