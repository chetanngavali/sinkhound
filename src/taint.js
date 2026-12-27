/**
 * Zero-dependency cross-file taint symbol graph for JavaScript and TypeScript.
 *
 * Links exported sink functions (e.g., db.js exporting `runQuery(id)`) with
 * importing callers that pass untrusted input (e.g., routes.js calling
 * `runQuery(req.query.id)`), and records provenance across file boundaries.
 */

import path from 'node:path';
import {
  analyzeFileContext,
  detectSanitizer,
  findTaintedReference,
  hasDirectTaintSource,
} from './analyzer.js';

const JS_TS_LANGS = new Set(['javascript', 'typescript']);
const RESOLVE_EXTS = ['', '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx', '/index.js', '/index.ts'];

const SINK_PATTERNS = [
  /\b(?:query|execute|exec|raw|all|get|run|prepare)\s*\(/,
  /\b(?:child_process\.)?(?:exec|execSync)\s*\(/,
  /(?<![.\w$])eval\s*\(/,
  /\bnew\s+Function\s*\(/,
  /\b(?:sendFile|readFile|readFileSync|writeFile|writeFileSync)\s*\(/,
];

function extractImports(codeLines) {
  const imports = [];
  const namedRe = /^\s*import\s+\{([^}]+)\}\s+from\s+['"]([^'"]+)['"]/;
  const defaultRe = /^\s*import\s+([a-zA-Z_$][\w$]*)\s+from\s+['"]([^'"]+)['"]/;
  const mixedRe = /^\s*import\s+([a-zA-Z_$][\w$]*)\s*,\s*\{([^}]+)\}\s+from\s+['"]([^'"]+)['"]/;
  const cjsNamedRe = /^\s*(?:const|let|var)\s+\{([^}]+)\}\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/;
  const cjsDefaultRe = /^\s*(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/;

  for (let i = 0; i < codeLines.length; i += 1) {
    const line = codeLines[i];
    let m = mixedRe.exec(line);
    if (m) {
      const specifier = m[3];
      if (!specifier.startsWith('.')) continue;
      imports.push({ localName: m[1], importedName: 'default', specifier });
      for (const part of m[2].split(',')) {
        const cleaned = part.trim();
        if (!cleaned) continue;
        const [orig, alias] = cleaned.split(/\s+as\s+/);
        imports.push({ localName: (alias || orig).trim(), importedName: orig.trim(), specifier });
      }
      continue;
    }

    m = namedRe.exec(line);
    if (m) {
      const specifier = m[2];
      if (!specifier.startsWith('.')) continue;
      for (const part of m[1].split(',')) {
        const cleaned = part.trim();
        if (!cleaned) continue;
        const [orig, alias] = cleaned.split(/\s+as\s+/);
        imports.push({ localName: (alias || orig).trim(), importedName: orig.trim(), specifier });
      }
      continue;
    }

    m = defaultRe.exec(line);
    if (m) {
      const specifier = m[2];
      if (!specifier.startsWith('.')) continue;
      imports.push({ localName: m[1], importedName: 'default', specifier });
      continue;
    }

    m = cjsNamedRe.exec(line);
    if (m) {
      const specifier = m[2];
      if (!specifier.startsWith('.')) continue;
      for (const part of m[1].split(',')) {
        const cleaned = part.trim();
        if (!cleaned) continue;
        const [orig, alias] = cleaned.split(/\s*:\s*/);
        imports.push({ localName: (alias || orig).trim(), importedName: orig.trim(), specifier });
      }
      continue;
    }

    m = cjsDefaultRe.exec(line);
    if (m) {
      const specifier = m[2];
      if (!specifier.startsWith('.')) continue;
      imports.push({ localName: m[1], importedName: 'default', specifier });
    }
  }
  return imports;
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
        if (started && depth === 0) {
          return i;
        }
      }
    }
  }
  return Math.min(codeLines.length - 1, startLineIdx + 40);
}

function extractExportedFunctions(codeLines) {
  const fns = [];
  const fnRe = /^\s*export\s+(default\s+)?(?:async\s+)?function\s*([a-zA-Z_$][\w$]*)?\s*\(([^)]*)\)/;
  const arrowRe = /^\s*export\s+(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/;
  const plainFnRe = /^\s*(?:async\s+)?function\s+([a-zA-Z_$][\w$]*)\s*\(([^)]*)\)/;
  const cjsExportFnRe = /^\s*(?:module\.)?exports\.([a-zA-Z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\s*\(([^)]*)\)|\(([^)]*)\)\s*=>)/;
  const cjsExportObjRe = /^\s*module\.exports\s*=\s*\{([^}]+)\}/;
  const cjsExportDefaultRe = /^\s*module\.exports\s*=\s*([a-zA-Z_$][\w$]*)\s*;?/;

  const plainFns = new Map();

  for (let i = 0; i < codeLines.length; i += 1) {
    const line = codeLines[i];
    let m = fnRe.exec(line);
    if (m) {
      const isDefault = Boolean(m[1]);
      const name = m[2] || (isDefault ? 'default' : null);
      if (!name) continue;
      const params = m[3]
        .split(',')
        .map((p) => p.split(':')[0].split('=')[0].trim())
        .filter((p) => /^[a-zA-Z_$][\w$]*$/.test(p));
      const endLineIdx = findMatchingBrace(codeLines, i);
      fns.push({
        name,
        isDefault,
        params,
        startLine: i + 1,
        endLine: endLineIdx + 1,
      });
      continue;
    }

    m = arrowRe.exec(line);
    if (m) {
      const name = m[1];
      const params = m[2]
        .split(',')
        .map((p) => p.split(':')[0].split('=')[0].trim())
        .filter((p) => /^[a-zA-Z_$][\w$]*$/.test(p));
      const endLineIdx = line.includes('{') ? findMatchingBrace(codeLines, i) : i;
      fns.push({
        name,
        isDefault: false,
        params,
        startLine: i + 1,
        endLine: endLineIdx + 1,
      });
      continue;
    }

    m = cjsExportFnRe.exec(line);
    if (m) {
      const name = m[1];
      const rawParams = m[2] ?? m[3] ?? '';
      const params = rawParams
        .split(',')
        .map((p) => p.split(':')[0].split('=')[0].trim())
        .filter((p) => /^[a-zA-Z_$][\w$]*$/.test(p));
      const endLineIdx = line.includes('{') ? findMatchingBrace(codeLines, i) : i;
      fns.push({
        name,
        isDefault: false,
        params,
        startLine: i + 1,
        endLine: endLineIdx + 1,
      });
      continue;
    }

    m = plainFnRe.exec(line);
    if (m) {
      const name = m[1];
      const params = m[2]
        .split(',')
        .map((p) => p.split(':')[0].split('=')[0].trim())
        .filter((p) => /^[a-zA-Z_$][\w$]*$/.test(p));
      const endLineIdx = findMatchingBrace(codeLines, i);
      plainFns.set(name, {
        name,
        isDefault: false,
        params,
        startLine: i + 1,
        endLine: endLineIdx + 1,
      });
    }
  }

  // Resolve `module.exports = { foo, bar }` and `module.exports = foo`
  for (const line of codeLines) {
    let m = cjsExportObjRe.exec(line);
    if (m) {
      for (const part of m[1].split(',')) {
        const cleaned = part.trim();
        if (!cleaned) continue;
        const [exportName, localName] = cleaned.split(/\s*:\s*/);
        const fn = plainFns.get((localName || exportName).trim());
        if (fn && !fns.some((f) => f.name === exportName.trim())) {
          fns.push({ ...fn, name: exportName.trim() });
        }
      }
      continue;
    }
    m = cjsExportDefaultRe.exec(line);
    if (m && plainFns.has(m[1])) {
      const fn = plainFns.get(m[1]);
      if (!fns.some((f) => f.isDefault)) {
        fns.push({ ...fn, name: fn.name, isDefault: true });
      }
    }
  }

  return fns;
}

function resolveImportPath(fromPath, specifier, fileMap) {
  const base = path.resolve(path.dirname(fromPath), specifier);
  for (const ext of RESOLVE_EXTS) {
    const candidate = path.normalize(base + ext);
    if (fileMap.has(candidate)) {
      return candidate;
    }
  }
  return null;
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Analyze a collection of JS/TS files to build cross-file taint links
 * connecting tainted callers to exported sink functions.
 *
 * @param {Array<{ path: string, relativePath: string, language: string, content: string }>} files
 * @returns {{ sinkLinks: Map<string, Array<{ lineStart: number, lineEnd: number, fnName: string, param: string, callerFile: string, callerLine: number, callerSource: string, chain: string[] }>> }}
 */
export function buildCrossFileTaint(files) {
  const fileMap = new Map();
  const analyzed = [];

  for (const file of files) {
    if (!JS_TS_LANGS.has(file.language)) continue;
    const normPath = path.normalize(file.path);
    const ctx = analyzeFileContext(file.content, file.language);
    const imports = extractImports(ctx.codeLines);
    const exports = extractExportedFunctions(ctx.codeLines);
    const entry = { ...file, normPath, ctx, imports, exports };
    fileMap.set(normPath, entry);
    analyzed.push(entry);
  }

  // Build summary of exported functions that pass a parameter into a sink unsanitized
  const exportedSinks = new Map(); // normPath -> Map<exportName, { startLine, endLine, sinkParams: Array<{ param, index, sinkLine }> }>
  for (const entry of analyzed) {
    const fnMap = new Map();
    for (const fn of entry.exports) {
      if (fn.params.length === 0) continue;
      const bodyLines = entry.ctx.codeLines.slice(fn.startLine - 1, fn.endLine);
      const sinkParams = [];

      for (let idx = 0; idx < fn.params.length; idx += 1) {
        const param = fn.params[idx];
        const paramRe = new RegExp(`\\b${escapeRegex(param)}\\b`);
        for (let offset = 0; offset < bodyLines.length; offset += 1) {
          const line = bodyLines[offset];
          if (!SINK_PATTERNS.some((re) => re.test(line))) continue;
          if (!paramRe.test(line)) continue;
          if (detectSanitizer(line, entry.language)) continue;
          sinkParams.push({
            param,
            index: idx,
            sinkLine: fn.startLine + offset,
          });
          break;
        }
      }

      if (sinkParams.length > 0) {
        const summary = {
          name: fn.name,
          startLine: fn.startLine,
          endLine: fn.endLine,
          sinkParams,
        };
        fnMap.set(fn.name, summary);
        if (fn.isDefault) {
          fnMap.set('default', summary);
        }
      }
    }
    if (fnMap.size > 0) {
      exportedSinks.set(entry.normPath, fnMap);
    }
  }

  // Build summary of exported functions that return tainted input directly
  const exportedSources = new Map(); // normPath -> Set<exportName>
  for (const entry of analyzed) {
    const srcSet = new Set();
    for (const fn of entry.exports) {
      const bodyLines = entry.ctx.codeLines.slice(fn.startLine - 1, fn.endLine);
      for (const line of bodyLines) {
        if (!/\breturn\b/.test(line)) continue;
        if (hasDirectTaintSource(line, entry.language)) {
          srcSet.add(fn.name);
          if (fn.isDefault) srcSet.add('default');
          break;
        }
        const ref = findTaintedReference(line, entry.ctx.taintedVars);
        if (ref && !ref.sanitized) {
          srcSet.add(fn.name);
          if (fn.isDefault) srcSet.add('default');
          break;
        }
      }
    }
    if (srcSet.size > 0) {
      exportedSources.set(entry.normPath, srcSet);
    }
  }

  // Track which variables in each caller receive tainted values from imported source functions
  const callerSourceVars = new Map(); // normPath -> Map<varName, { line, source }>
  for (const caller of analyzed) {
    const varMap = new Map();
    for (const imp of caller.imports) {
      const targetPath = resolveImportPath(caller.normPath, imp.specifier, fileMap);
      if (!targetPath) continue;
      const srcSet = exportedSources.get(targetPath);
      if (!srcSet || !srcSet.has(imp.importedName)) continue;

      const assignRe = new RegExp(`^\\s*(?:const|let|var)\\s+([a-zA-Z_$][\\w$]*)\\s*=\\s*(?:await\\s+)?${escapeRegex(imp.localName)}\\s*\\(`);
      for (let i = 0; i < caller.ctx.codeLines.length; i += 1) {
        const m = assignRe.exec(caller.ctx.codeLines[i]);
        if (m) {
          varMap.set(m[1], { line: i + 1, source: `${imp.localName}() from ${imp.specifier}` });
        }
      }
    }
    if (varMap.size > 0) {
      callerSourceVars.set(caller.normPath, varMap);
    }
  }

  // Pass 2: propagate wrapper sinks across files (e.g. routes.js -> service.js -> db.js)
  for (let pass = 0; pass < 2; pass += 1) {
    let added = false;
    for (const entry of analyzed) {
      for (const imp of entry.imports) {
        const targetPath = resolveImportPath(entry.normPath, imp.specifier, fileMap);
        if (!targetPath) continue;
        const targetSinks = exportedSinks.get(targetPath);
        if (!targetSinks) continue;
        const calleeSink = targetSinks.get(imp.importedName);
        if (!calleeSink) continue;

        const callRe = new RegExp(`\\b${escapeRegex(imp.localName)}\\s*\\(([^)]*)\\)`);
        for (const fn of entry.exports) {
          if (fn.params.length === 0) continue;
          const bodyLines = entry.ctx.codeLines.slice(fn.startLine - 1, fn.endLine);
          for (let offset = 0; offset < bodyLines.length; offset += 1) {
            const m = callRe.exec(bodyLines[offset]);
            if (!m) continue;
            const args = m[1].split(',').map((a) => a.trim());
            for (const sp of calleeSink.sinkParams) {
              const arg = args[sp.index];
              if (!arg || detectSanitizer(arg, entry.language)) continue;
              const paramIdx = fn.params.findIndex((p) => new RegExp(`\\b${escapeRegex(p)}\\b`).test(arg));
              if (paramIdx === -1) continue;

              if (!exportedSinks.has(entry.normPath)) {
                exportedSinks.set(entry.normPath, new Map());
              }
              const entryMap = exportedSinks.get(entry.normPath);
              const existing = entryMap.get(fn.name);
              const paramName = fn.params[paramIdx];
              if (!existing) {
                const wrapper = {
                  name: fn.name,
                  startLine: fn.startLine,
                  endLine: fn.endLine,
                  sinkParams: [{ param: paramName, index: paramIdx, sinkLine: fn.startLine + offset }],
                  forwardsToList: [{ targetPath, fnName: calleeSink.name, sinkLine: sp.sinkLine, param: sp.param }],
                };
                entryMap.set(fn.name, wrapper);
                if (fn.isDefault) entryMap.set('default', wrapper);
                added = true;
              } else if (!existing.sinkParams.some((p) => p.index === paramIdx)) {
                existing.sinkParams.push({ param: paramName, index: paramIdx, sinkLine: fn.startLine + offset });
                existing.forwardsToList = existing.forwardsToList || [];
                existing.forwardsToList.push({ targetPath, fnName: calleeSink.name, sinkLine: sp.sinkLine, param: sp.param });
                added = true;
              }
            }
          }
        }
      }
    }
    if (!added) break;
  }

  // Scan importing callers for calls into exported sink functions with tainted arguments
  const sinkLinks = new Map(); // targetNormPath -> Array<link>
  function recordLink(targetPath, sinkSummary, sp, caller, callerLine, callerSource, chain) {
    if (!sinkLinks.has(targetPath)) {
      sinkLinks.set(targetPath, []);
    }
    sinkLinks.get(targetPath).push({
      lineStart: sinkSummary.startLine,
      lineEnd: sinkSummary.endLine,
      sinkLine: sp.sinkLine,
      fnName: sinkSummary.name,
      param: sp.param,
      callerFile: caller.relativePath,
      callerLine,
      callerSource,
      chain,
    });
    if (Array.isArray(sinkSummary.forwardsToList)) {
      for (const fwd of sinkSummary.forwardsToList) {
        const fwdMap = exportedSinks.get(fwd.targetPath);
        const fwdSummary = fwdMap?.get(fwd.fnName);
        if (fwdSummary) {
          const fwdParam = fwdSummary.sinkParams.find((p) => p.param === fwd.param) || fwdSummary.sinkParams[0];
          if (fwdParam) {
            recordLink(
              fwd.targetPath,
              fwdSummary,
              fwdParam,
              caller,
              callerLine,
              callerSource,
              [...chain, `${fwd.fnName}(${fwd.param})`],
            );
          }
        }
      }
    }
  }

  for (const caller of analyzed) {
    const extraSources = callerSourceVars.get(caller.normPath);
    for (const imp of caller.imports) {
      const targetPath = resolveImportPath(caller.normPath, imp.specifier, fileMap);
      if (!targetPath) continue;
      const targetSinks = exportedSinks.get(targetPath);
      if (!targetSinks) continue;
      const sinkSummary = targetSinks.get(imp.importedName);
      if (!sinkSummary) continue;

      const callRe = new RegExp(`\\b${escapeRegex(imp.localName)}\\s*\\(([^)]*)\\)`);
      for (let i = 0; i < caller.ctx.codeLines.length; i += 1) {
        const line = caller.ctx.codeLines[i];
        if (/^\s*import\b/.test(line) || /\brequire\s*\(/.test(line)) continue;
        const m = callRe.exec(line);
        if (!m) continue;

        const args = m[1].split(',').map((a) => a.trim());
        for (const sp of sinkSummary.sinkParams) {
          const arg = args[sp.index];
          if (!arg) continue;
          if (detectSanitizer(arg, caller.language)) continue;

          let callerSource = null;
          let chain = null;
          if (hasDirectTaintSource(arg, caller.language)) {
            callerSource = `${arg}`;
            chain = [`${caller.relativePath}:${i + 1} (${arg})`, `${imp.localName}(${sp.param})`];
          } else {
            const ref = findTaintedReference(arg, caller.ctx.taintedVars);
            if (ref && !ref.sanitized && ref.line <= i + 1) {
              callerSource = `${ref.name} ← ${ref.source}`;
              chain = [
                `${caller.relativePath}:${i + 1} (${ref.name})`,
                `${imp.localName}(${sp.param})`,
              ];
            } else if (extraSources) {
              const srcRef = findTaintedReference(arg, extraSources);
              if (srcRef && srcRef.line <= i + 1) {
                callerSource = `${srcRef.name} ← ${srcRef.source}`;
                chain = [
                  `${caller.relativePath}:${i + 1} (${srcRef.name} ← ${srcRef.source})`,
                  `${imp.localName}(${sp.param})`,
                ];
              }
            }
          }

          if (callerSource) {
            recordLink(targetPath, sinkSummary, sp, caller, i + 1, callerSource, chain);
          }
        }
      }
    }
  }

  return { sinkLinks };
}
