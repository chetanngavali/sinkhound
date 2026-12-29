const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const BLUE = '\x1b[34m';
const MAGENTA = '\x1b[35m';
const CYAN = '\x1b[36m';
const WHITE = '\x1b[37m';
const BG_RED = '\x1b[41m';
const BG_YELLOW = '\x1b[43m';
const BG_BLUE = '\x1b[44m';
const BG_MAGENTA = '\x1b[45m';
const BG_GRAY = '\x1b[100m';

function createStyler(useColor) {
  const wrap = (code) => (text) => (useColor ? `${code}${text}${RESET}` : String(text));
  return {
    bold: wrap(BOLD),
    dim: wrap(DIM),
    red: wrap(RED),
    green: wrap(GREEN),
    yellow: wrap(YELLOW),
    blue: wrap(BLUE),
    magenta: wrap(MAGENTA),
    cyan: wrap(CYAN),
    white: wrap(WHITE),
    badgeCritical: (t) => (useColor ? `${BOLD}${BG_RED}${WHITE} ${t} ${RESET}` : `[${t}]`),
    badgeHigh: (t) => (useColor ? `${BOLD}${BG_MAGENTA}${WHITE} ${t} ${RESET}` : `[${t}]`),
    badgeMedium: (t) => (useColor ? `${BOLD}${BG_YELLOW}\x1b[30m ${t} ${RESET}` : `[${t}]`),
    badgeLow: (t) => (useColor ? `${BOLD}${BG_BLUE}${WHITE} ${t} ${RESET}` : `[${t}]`),
    badgeInfo: (t) => (useColor ? `${BOLD}${BG_GRAY}${WHITE} ${t} ${RESET}` : `[${t}]`),
  };
}

function severityBadge(s, severity) {
  const label = severity.toUpperCase();
  if (severity === 'critical') return s.badgeCritical(label);
  if (severity === 'high') return s.badgeHigh(label);
  if (severity === 'medium') return s.badgeMedium(label);
  if (severity === 'low') return s.badgeLow(label);
  return s.badgeInfo(label);
}

function severityColor(s, severity) {
  if (severity === 'critical') return s.red;
  if (severity === 'high') return s.magenta;
  if (severity === 'medium') return s.yellow;
  if (severity === 'low') return s.blue;
  return s.dim;
}

function renderScoreBar(s, score) {
  const width = 20;
  const filled = Math.round((score / 100) * width);
  const empty = width - filled;
  const bar = '█'.repeat(filled) + '░'.repeat(empty);
  if (score >= 90) return s.green(bar);
  if (score >= 70) return s.yellow(bar);
  return s.red(bar);
}

function gradeColor(s, grade) {
  if (grade === 'A+' || grade === 'A') return s.green(s.bold(grade));
  if (grade === 'B' || grade === 'C') return s.yellow(s.bold(grade));
  return s.red(s.bold(grade));
}

export function shouldUseColor(explicitNoColor = false) {
  if (explicitNoColor) return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  if (process.env.NO_COLOR !== undefined) return false;
  return Boolean(process.stdout.isTTY);
}

/**
 * Format scan results as rich ANSI terminal output.
 * @param {object} report
 * @param {object} [options]
 * @param {boolean} [options.color]
 * @param {boolean} [options.quiet]
 */
export function formatPretty(report, options = {}) {
  const useColor = options.color !== undefined ? options.color : shouldUseColor();
  const s = createStyler(useColor);
  const lines = [];

  lines.push('');
  lines.push(`${s.bold(s.cyan('  SINKHOUND'))} ${s.dim(`v${report.version}  ·  Zero-Dependency Security Scanner`)}`);
  lines.push(s.dim('  ────────────────────────────────────────────────────────────'));
  lines.push(`  ${s.dim('Target:')} ${report.target}`);
  if (report.configPath) {
    lines.push(`  ${s.dim('Config:')} ${report.configPath}`);
  }
  lines.push(
    `  ${s.dim('Scope:')}  ${report.stats.filesScanned} files scanned  ·  ` +
    `${report.stats.rulesExecuted} rules  ·  ${report.durationMs} ms`,
  );
  lines.push('');

  if (report.findings.length === 0) {
    lines.push(`  ${s.green(s.bold('✔ No vulnerabilities detected!'))}`);
    lines.push('');
  } else if (!options.quiet) {
    for (const f of report.findings) {
      const colorFn = severityColor(s, f.severity);
      const loc = `${f.file}:${f.line}:${f.column}`;
      const tags = [f.ruleId, f.cwe, f.owasp].filter(Boolean).join(' · ');

      lines.push(`  ${severityBadge(s, f.severity)}  ${s.bold(f.title)}  ${s.dim(tags)}`);
      lines.push(`  ${s.cyan('→')} ${s.bold(loc)}`);

      if (f.tainted && f.taintSource) {
        lines.push(`  ${s.yellow('⚡ Taint flow:')} ${s.dim(f.taintSource)}`);
      }

      // Code frame
      const maxLineNum = Math.max(
        f.line,
        ...f.contextBefore.map((c) => c.line),
        ...f.contextAfter.map((c) => c.line),
      );
      const gutterWidth = String(maxLineNum).length;

      for (const ctx of f.contextBefore) {
        const num = String(ctx.line).padStart(gutterWidth, ' ');
        lines.push(`    ${s.dim(`${num} │ ${ctx.text}`)}`);
      }

      const activeNum = String(f.line).padStart(gutterWidth, ' ');
      const displayLine = f.snippet.length > 140 ? `${f.snippet.slice(0, 137)}...` : f.snippet;
      lines.push(`    ${colorFn(s.bold(activeNum))} ${s.dim('│')} ${displayLine}`);

      const caretStart = Math.max(0, Math.min(f.column - 1, Math.max(0, displayLine.length - 1)));
      const caretLen = Math.max(1, Math.min(f.endColumn - f.column, displayLine.length - caretStart));
      const pad = ' '.repeat(gutterWidth);
      const caret = `${' '.repeat(caretStart)}${'^'.repeat(caretLen)}`;
      lines.push(`    ${pad} ${s.dim('│')} ${colorFn(caret)}`);

      for (const ctx of f.contextAfter) {
        const num = String(ctx.line).padStart(gutterWidth, ' ');
        lines.push(`    ${s.dim(`${num} │ ${ctx.text}`)}`);
      }

      lines.push(`    ${s.dim('Issue:')} ${f.message}`);
      lines.push(`    ${s.green('Fix:')}   ${s.dim(f.remediation)}`);
      lines.push('');
    }
  }

  // Summary Box
  const { bySeverity, score, grade, totalFindings, suppressedInline, baselineSkipped, taintedFindings } = report.stats;
  lines.push(s.dim('  ────────────────────────────────────────────────────────────'));
  lines.push(
    `  ${s.bold('Summary:')}  ` +
    `${bySeverity.critical > 0 ? s.red(s.bold(`${bySeverity.critical} critical`)) : s.dim('0 critical')}  ·  ` +
    `${bySeverity.high > 0 ? s.magenta(s.bold(`${bySeverity.high} high`)) : s.dim('0 high')}  ·  ` +
    `${bySeverity.medium > 0 ? s.yellow(s.bold(`${bySeverity.medium} medium`)) : s.dim('0 medium')}  ·  ` +
    `${bySeverity.low > 0 ? s.blue(s.bold(`${bySeverity.low} low`)) : s.dim('0 low')}  ·  ` +
    `${s.dim(`${bySeverity.info} info`)}`,
  );
  lines.push(
    `  ${s.bold('Score:')}    ${renderScoreBar(s, score)}  ${s.bold(`${score}/100`)}  Grade ${gradeColor(s, grade)}`,
  );

  const metaNotes = [`${totalFindings} finding${totalFindings === 1 ? '' : 's'}`];
  if (taintedFindings > 0) metaNotes.push(`${taintedFindings} taint-linked`);
  if (suppressedInline > 0) metaNotes.push(`${suppressedInline} ignored inline`);
  if (baselineSkipped > 0) metaNotes.push(`${baselineSkipped} in baseline`);
  lines.push(`  ${s.dim(metaNotes.join('  ·  '))}`);

  const cls = report.stats.classification?.byVerdict;
  if (cls && totalFindings > 0) {
    lines.push(
      `  ${s.dim('Verification:')} ` +
      `${cls.confirmed || 0} confirmed  ·  ` +
      `${cls.likely || 0} likely  ·  ` +
      `${cls['needs-review'] || 0} needs-review  ·  ` +
      `${cls['likely-false-positive'] || 0} likely-fp`,
    );
  }
  lines.push('');

  return lines.join('\n');
}
