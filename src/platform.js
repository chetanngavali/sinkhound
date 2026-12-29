/**
 * Platform, conditional-compilation, and sandbox/trust-boundary analyzer
 * for Sinkhound v2.0.
 *
 * Parses `#ifdef`, `#ifndef`, `#if`, `#elif`, `#else`, `#endif` directive stacks
 * and classifies Windows, Linux, macOS, Android, WASM, architecture, and
 * sandbox/IPC/privilege trust boundaries.
 */

const PLATFORM_TAGS = [
  { tag: 'android', re: /\b(?:ANDROID|__ANDROID__|OS_ANDROID)\b/i },
  { tag: 'windows', re: /\b(?:_WIN32|_WIN64|WIN32|WIN64|XP_WIN|OS_WIN|process\.platform.*win32)\b/i },
  { tag: 'linux', re: /\b(?:__linux__|LINUX|XP_LINUX|OS_LINUX|process\.platform.*linux)\b/i },
  { tag: 'macos', re: /\b(?:__APPLE__|XP_MACOSX|OS_MACOSX|process\.platform.*darwin)\b/i },
  { tag: 'wasm', re: /\b(?:__EMSCRIPTEN__|__wasm__|WASM|WEBASSEMBLY|rlbox|wasm32)\b/i },
  { tag: 'arm64', re: /\b(?:__aarch64__|_M_ARM64|arm64)\b/i },
  { tag: 'x86_64', re: /\b(?:__x86_64__|_M_X64|amd64)\b/i },
  { tag: 'x86', re: /\b(?:__i386__|_M_IX86|x86)\b/i },
];

const SANDBOX_PATTERNS = [
  { kind: 'wasm-sandbox', re: /\b(?:rlbox|wasm_sandbox|WebAssembly\.instantiate|sandbox_invoke|sandbox_callback)\b/i },
  { kind: 'ipc-boundary', re: /\b(?:ipcMain|ipcRenderer|IPDL|Recv[A-Z]\w*|PContent|SendAsync|postMessage)\b/ },
  { kind: 'process-boundary', re: /\b(?:ContentProcess|ChildProcess|fork\s*\(|child_process\.fork|seccomp|pledge\s*\(|unveil\s*\(|sandbox_init)\b/ },
  { kind: 'privilege-transition', re: /\b(?:setuid|seteuid|setgid|capset|dropPrivileges|sudo|runAsUser)\b/ },
  { kind: 'host-callback', re: /\b(?:register_callback|host_callback|expose_to_sandbox|sandbox\.register)\b/i },
];

const VALIDATION_BEFORE_BOUNDARY_RE = /\b(?:verify|validate|checkBounds|isValid|assert|CHECK|MOZ_RELEASE_ASSERT|schema\.parse)\s*\(/;

function extractTags(expr) {
  const tags = [];
  for (const p of PLATFORM_TAGS) {
    if (p.re.test(expr)) tags.push(p.tag);
  }
  return tags;
}

/**
 * Analyze active preprocessor / platform guards governing `targetLine`.
 * @param {string[]} rawLines
 * @param {number} targetLine 1-indexed
 */
const IF_DIRECTIVE_RE = /^\s*#\s*(ifdef|ifndef|if)\s+(.+)/;
const ELIF_DIRECTIVE_RE = /^\s*#\s*elif\s+(.+)/;

export function analyzePlatformContext(rawLines, targetLine) {
  const stack = []; // { kind, expr, negated, tags, line }
  const idx = Math.max(0, targetLine - 1);

  for (let i = 0; i <= idx && i < rawLines.length; i += 1) {
    const line = rawLines[i] ?? '';
    let m = IF_DIRECTIVE_RE.exec(line);
    if (m) {
      const kind = m[1];
      const expr = m[2].trim();
      stack.push({
        kind,
        expr,
        negated: kind === 'ifndef',
        tags: extractTags(expr),
        line: i + 1,
      });
      continue;
    }

    m = ELIF_DIRECTIVE_RE.exec(line);
    if (m && stack.length > 0) {
      const expr = m[1].trim();
      stack[stack.length - 1] = {
        kind: 'elif',
        expr,
        negated: false,
        tags: extractTags(expr),
        line: i + 1,
      };
      continue;
    }

    if (/^\s*#\s*else\b/.test(line) && stack.length > 0) {
      const top = stack[stack.length - 1];
      stack[stack.length - 1] = {
        ...top,
        kind: 'else',
        negated: !top.negated,
        line: i + 1,
      };
      continue;
    }

    if (/^\s*#\s*endif\b/.test(line) && stack.length > 0) {
      stack.pop();
    }
  }

  const activeTags = [...new Set(stack.filter((s) => !s.negated).flatMap((s) => s.tags))];
  const excludedTags = [...new Set(stack.filter((s) => s.negated).flatMap((s) => s.tags))];
  const featureFlags = stack
    .map((s) => s.expr)
    .filter((expr) => /^[A-Z][A-Z0-9_]+$/.test(expr) && extractTags(expr).length === 0);

  // Also check JS/Python/Go runtime platform checks just above the line
  const lookback = Math.max(0, idx - 12);
  for (let i = idx; i >= lookback; i -= 1) {
    const line = rawLines[i] ?? '';
    if (/\b(?:process\.platform|sys\.platform|os\.name)\b/.test(line) || /^\s*\/\/\s*go:build\b/.test(line) || /^\s*#\[cfg\(/.test(line)) {
      for (const tag of extractTags(line)) {
        if (!activeTags.includes(tag)) activeTags.push(tag);
      }
    }
  }

  return {
    guards: stack.map((s) => ({ kind: s.kind, expr: s.expr, negated: s.negated, line: s.line })),
    activePlatforms: activeTags,
    excludedPlatforms: excludedTags,
    featureFlags,
  };
}

/**
 * Determine whether platform-restricted code is exposed on `targetPlatform`.
 * @param {object} platformCtx result of `analyzePlatformContext()`
 * @param {string | null} [targetPlatform=null] e.g. 'linux', 'windows', 'android'
 */
export function evaluatePlatformExposure(platformCtx, targetPlatform = null) {
  if (!platformCtx) {
    return { status: 'UNKNOWN', detail: 'No platform context available.' };
  }
  const active = platformCtx.activePlatforms || [];
  const excluded = platformCtx.excludedPlatforms || [];

  if (!targetPlatform) {
    if (active.length > 0) {
      return {
        status: 'PLATFORM_RESTRICTED',
        detail: `Restricted to platform(s): ${active.join(', ')}.`,
      };
    }
    return { status: 'ALL_PLATFORMS', detail: 'No platform restriction detected.' };
  }

  const target = String(targetPlatform).toLowerCase();
  if (excluded.includes(target)) {
    return {
      status: 'PLATFORM_RESTRICTED',
      detail: `Explicitly excluded on target platform "${target}".`,
    };
  }
  const osTags = active.filter((t) => ['android', 'windows', 'linux', 'macos'].includes(t));
  if (osTags.length > 0 && !osTags.includes(target)) {
    return {
      status: 'PLATFORM_RESTRICTED',
      detail: `Restricted to [${osTags.join(', ')}]; does not apply to target platform "${target}".`,
    };
  }
  return {
    status: 'EXPOSED',
    detail: `Applicable to target platform "${target}".`,
  };
}

/**
 * Detect sandbox, IPC, process, and privilege trust boundaries around `targetLine`.
 * @param {string[]} codeLines
 * @param {number} targetLine 1-indexed
 */
export function analyzeSandboxBoundaries(codeLines, targetLine) {
  const idx = Math.max(0, targetLine - 1);
  const start = Math.max(0, idx - 25);
  const end = Math.min(codeLines.length - 1, idx + 10);
  const slice = codeLines.slice(start, end + 1);
  const joined = slice.join('\n');

  const boundaries = [];
  for (const p of SANDBOX_PATTERNS) {
    if (p.re.test(joined)) boundaries.push(p.kind);
  }

  const inSandbox = boundaries.includes('wasm-sandbox') || boundaries.includes('process-boundary');
  const hasHostCallback = boundaries.includes('host-callback');
  const hasValidationBeforeBoundary = VALIDATION_BEFORE_BOUNDARY_RE.test(
    codeLines.slice(start, idx + 1).join('\n'),
  );

  let impact = 'UNCONTAINED';
  let detail = 'No sandbox containment boundary detected.';
  if (inSandbox) {
    impact = 'CONTAINED_IN_SANDBOX';
    detail = hasHostCallback
      ? 'Code runs inside a sandbox boundary with host callbacks exposed; impact is contained unless callback escape is proven.'
      : 'Code runs inside a sandbox/process boundary; memory corruption is NOT automatically a sandbox escape.';
  } else if (boundaries.includes('ipc-boundary')) {
    impact = 'CROSS_BOUNDARY_REVIEW';
    detail = hasValidationBeforeBoundary
      ? 'IPC boundary detected with nearby validation check.'
      : 'IPC boundary detected without visible validation check.';
  }

  return {
    inSandbox,
    boundaries,
    hasHostCallback,
    hasValidationBeforeBoundary,
    impact,
    detail,
  };
}
