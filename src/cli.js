import fs from 'node:fs';
import path from 'node:path';
import { scan, writeBaseline, VERSION } from './scanner.js';
import { formatReport, FORMATS } from './reporters/index.js';
import { shouldUseColor } from './reporters/pretty.js';
import { RULES, CATEGORIES, SEVERITY_RANK, getRuleById } from './rules/index.js';
import { createStarterConfig } from './config.js';

function splitCsv(values) {
  return values
    .flatMap((v) => String(v).split(','))
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Zero-dependency CLI argument parser.
 * @param {string[]} argv
 */
export function parseArgs(argv) {
  const opts = {
    command: 'scan',
    target: '.',
    explainId: null,
    format: undefined,
    output: null,
    minSeverity: undefined,
    failOn: undefined,
    categories: [],
    includeRules: [],
    excludeRules: [],
    exclude: [],
    configPath: null,
    useGitignore: undefined,
    showSecrets: undefined,
    baseline: undefined,
    writeBaseline: null,
    compare: null,
    changedOnly: false,
    ignoreTests: false,
    allFindings: false,
    maxFindings: undefined,
    failOnNew: false,
    noColor: false,
    quiet: false,
    help: false,
    version: false,
    listRules: false,
  };

  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for option ${arg}`);
      }
      i += 1;
      return argv[i];
    };

    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--list-rules') {
      opts.listRules = true;
    } else if (arg === '--explain') {
      opts.command = 'explain';
      opts.explainId = next();
    } else if (arg === '-f' || arg === '--format') {
      opts.format = next();
    } else if (arg.startsWith('--format=')) {
      opts.format = arg.slice('--format='.length);
    } else if (arg === '--json') {
      opts.format = 'json';
    } else if (arg === '-o' || arg === '--output') {
      opts.output = next();
    } else if (arg.startsWith('--output=')) {
      opts.output = arg.slice('--output='.length);
    } else if (arg === '-s' || arg === '--min-severity' || arg === '--severity') {
      opts.minSeverity = next().toLowerCase();
    } else if (arg.startsWith('--min-severity=')) {
      opts.minSeverity = arg.slice('--min-severity='.length).toLowerCase();
    } else if (arg === '--fail-on') {
      opts.failOn = next().toLowerCase();
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length).toLowerCase();
    } else if (arg === '-c' || arg === '--category') {
      opts.categories.push(next());
    } else if (arg.startsWith('--category=')) {
      opts.categories.push(arg.slice('--category='.length));
    } else if (arg === '--rule') {
      opts.includeRules.push(next());
    } else if (arg === '--exclude-rule') {
      opts.excludeRules.push(next());
    } else if (arg === '-e' || arg === '--exclude') {
      opts.exclude.push(next());
    } else if (arg.startsWith('--exclude=')) {
      opts.exclude.push(arg.slice('--exclude='.length));
    } else if (arg === '--config') {
      opts.configPath = next();
    } else if (arg === '--no-gitignore') {
      opts.useGitignore = false;
    } else if (arg === '--show-secrets') {
      opts.showSecrets = true;
    } else if (arg === '--baseline') {
      opts.baseline = next();
    } else if (arg === '--write-baseline') {
      opts.writeBaseline = next();
    } else if (arg === '--compare') {
      opts.compare = next();
    } else if (arg.startsWith('--compare=')) {
      opts.compare = arg.slice('--compare='.length);
    } else if (arg === '--changed-only') {
      opts.changedOnly = true;
    } else if (arg === '--ignore-tests') {
      opts.ignoreTests = true;
    } else if (arg === '--all-findings' || arg === '--include-all') {
      opts.allFindings = true;
    } else if (arg === '--max-findings') {
      opts.maxFindings = Number(next());
    } else if (arg.startsWith('--max-findings=')) {
      opts.maxFindings = Number(arg.slice('--max-findings='.length));
    } else if (arg === '--fail-on-new') {
      opts.failOnNew = true;
    } else if (arg === '--no-color') {
      opts.noColor = true;
    } else if (arg === '-q' || arg === '--quiet') {
      opts.quiet = true;
    } else if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  if (opts.command === 'scan' && positionals.length > 0) {
    const first = positionals[0];
    if (first === 'init') {
      opts.command = 'init';
    } else if (first === 'hook' && positionals[1] === 'install') {
      opts.command = 'hook-install';
    } else if (first === 'rules') {
      opts.listRules = true;
    } else if (first === 'explain') {
      opts.command = 'explain';
      opts.explainId = positionals[1] || null;
    } else if (first === 'scan') {
      opts.target = positionals[1] || '.';
    } else {
      opts.target = first;
    }
  }

  opts.categories = splitCsv(opts.categories);
  opts.includeRules = splitCsv(opts.includeRules);
  opts.excludeRules = splitCsv(opts.excludeRules);

  return opts;
}

function printHelp() {
  return `
  sinkhound v${VERSION} — Zero-dependency source code vulnerability scanner

  USAGE
    sinkhound [path] [options]
    sinkhound init                  Create starter .sinkhoundrc.json
    sinkhound hook install          Install Git pre-commit hook (blocks high+ on changed files)
    sinkhound rules                 List all built-in security rules
    sinkhound explain <RULE_ID>     Show details and safe/unsafe code examples

  OPTIONS
    -f, --format <fmt>        Output format: ${FORMATS.join(', ')} (default: pretty)
        --json                Shortcut for --format json
    -o, --output <file>       Write report output to a file
    -s, --min-severity <lvl>  Minimum severity to report: info, low, medium, high, critical
        --fail-on <lvl>       Exit 1 if finding >= level, or "none" (default: high)
    -c, --category <cat>      Filter by category (${CATEGORIES.join(', ')})
        --rule <ID>           Run only specified rule ID(s) (comma-separated or repeatable)
        --exclude-rule <ID>   Skip specified rule ID(s)
    -e, --exclude <glob>      Exclude path glob pattern (repeatable)
        --config <file>       Path to custom config JSON
        --baseline <file>     Suppress findings already recorded in baseline JSON
        --write-baseline <f>  Save current finding fingerprints to baseline JSON
        --compare <file>      Diff findings against a previous JSON report
        --changed-only        Scan only modified/untracked files in Git
        --ignore-tests        Ignore findings in test/spec files
        --all-findings        Include informational/test/build observations in main output
        --max-findings <n>    Exit 1 if total findings exceed <n>
        --fail-on-new         With --compare, exit 1 only on newly introduced findings
        --no-gitignore        Do not respect .gitignore files
        --show-secrets        Display raw matched secrets instead of masked previews
        --no-color            Disable ANSI colors
    -q, --quiet               Show summary only (for pretty format)
    -v, --version             Print version
    -h, --help                Show this help

  EXAMPLES
    sinkhound .
    sinkhound ./src --fail-on medium
    sinkhound . --format html --output sinkhound-report.html
    sinkhound . --format sarif --output results.sarif
    sinkhound explain INJ-001
`;
}

function printRulesList() {
  const lines = [
    '',
    `  Sinkhound Built-in Security Rules (${RULES.length} total)`,
    '  ────────────────────────────────────────────────────────────',
    '',
  ];
  for (const r of RULES) {
    const sev = r.severity.toUpperCase().padEnd(8, ' ');
    const cat = r.category.padEnd(15, ' ');
    const cwe = (r.cwe || '').padEnd(8, ' ');
    lines.push(`  ${r.id.padEnd(8, ' ')}  ${sev}  ${cat}  ${cwe}  ${r.title}`);
  }
  lines.push('');
  lines.push('  Tip: run `sinkhound explain <RULE_ID>` for remediation and code examples.');
  lines.push('');
  return lines.join('\n');
}

function printRuleExplanation(ruleId) {
  if (!ruleId) {
    throw new Error('Please specify a rule ID, e.g.: sinkhound explain INJ-001');
  }
  const rule = getRuleById(ruleId);
  if (!rule) {
    throw new Error(`Rule "${ruleId}" not found. Run "sinkhound rules" to view all IDs.`);
  }
  const langs = rule.languages.includes('*') ? 'All languages' : rule.languages.join(', ');
  return [
    '',
    `  ${rule.id} — ${rule.title}`,
    '  ────────────────────────────────────────────────────────────',
    `  Severity:     ${rule.severity.toUpperCase()}`,
    `  Confidence:   ${rule.confidence}`,
    `  Category:     ${rule.category}`,
    `  CWE / OWASP:  ${rule.cwe} · ${rule.owasp}`,
    `  Languages:    ${langs}`,
    '',
    `  Description:`,
    `    ${rule.message}`,
    '',
    `  Remediation:`,
    `    ${rule.remediation}`,
    '',
    `  Vulnerable example:`,
    `    ${rule.example.bad.replace(/\n/g, '\n    ')}`,
    '',
    `  Safe example:`,
    `    ${rule.example.good.replace(/\n/g, '\n    ')}`,
    '',
  ].join('\n');
}

function shouldFail(report, failOnLevel, { maxFindings, failOnNew } = {}) {
  if (maxFindings !== undefined && !Number.isNaN(maxFindings) && report.stats.totalFindings > maxFindings) {
    return true;
  }
  if (failOnNew && report.comparison) {
    const newSet = new Set(report.comparison.newFingerprints || []);
    if (!failOnLevel || failOnLevel === 'none') return newSet.size > 0;
    const threshold = SEVERITY_RANK[failOnLevel];
    if (threshold === undefined) {
      throw new Error(`Invalid --fail-on level "${failOnLevel}". Use none, info, low, medium, high, or critical.`);
    }
    return report.findings.some((f) => newSet.has(f.fingerprint) && (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
  }
  if (!failOnLevel || failOnLevel === 'none') return false;
  const threshold = SEVERITY_RANK[failOnLevel];
  if (threshold === undefined) {
    throw new Error(`Invalid --fail-on level "${failOnLevel}". Use none, info, low, medium, high, or critical.`);
  }
  return report.findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
}

function installPreCommitHook(cwd = process.cwd()) {
  const gitDir = path.resolve(cwd, '.git');
  if (!fs.existsSync(gitDir)) {
    throw new Error('No .git directory found in the current folder.');
  }
  const hooksDir = path.join(gitDir, 'hooks');
  fs.mkdirSync(hooksDir, { recursive: true });
  const hookPath = path.join(hooksDir, 'pre-commit');
  const script = [
    '#!/bin/sh',
    '# Installed by Sinkhound',
    'npx sinkhound --changed-only --fail-on high',
    '',
  ].join('\n');
  fs.writeFileSync(hookPath, script, { encoding: 'utf8', mode: 0o755 });
  return hookPath;
}

/**
 * Run the CLI with given argv and return numeric exit code.
 * @param {string[]} [argv=process.argv.slice(2)]
 * @returns {number}
 */
export function runCli(argv = process.argv.slice(2)) {
  try {
    const opts = parseArgs(argv);

    if (opts.help) {
      process.stdout.write(printHelp());
      return 0;
    }

    if (opts.version) {
      process.stdout.write(`${VERSION}\n`);
      return 0;
    }

    if (opts.listRules) {
      process.stdout.write(printRulesList());
      return 0;
    }

    if (opts.command === 'explain') {
      process.stdout.write(printRuleExplanation(opts.explainId));
      return 0;
    }

    if (opts.command === 'init') {
      const targetFile = path.resolve('.sinkhoundrc.json');
      if (fs.existsSync(targetFile)) {
        process.stderr.write(`Config file already exists: ${targetFile}\n`);
        return 1;
      }
      fs.writeFileSync(targetFile, createStarterConfig(), 'utf8');
      process.stdout.write(`Created ${targetFile}\n`);
      return 0;
    }

    if (opts.command === 'hook-install') {
      const hookPath = installPreCommitHook();
      process.stdout.write(`Installed Sinkhound pre-commit hook at ${hookPath}\n`);
      return 0;
    }

    const report = scan(opts.target, {
      configPath: opts.configPath || undefined,
      minSeverity: opts.minSeverity,
      categories: opts.categories.length > 0 ? opts.categories : undefined,
      includeRules: opts.includeRules.length > 0 ? opts.includeRules : undefined,
      excludeRules: opts.excludeRules.length > 0 ? opts.excludeRules : undefined,
      exclude: opts.exclude.length > 0 ? opts.exclude : undefined,
      useGitignore: opts.useGitignore,
      showSecrets: opts.showSecrets,
      baseline: opts.baseline,
      compare: opts.compare || undefined,
      changedOnly: opts.changedOnly || undefined,
      ignoreTests: opts.ignoreTests || undefined,
      includeAll: opts.allFindings || undefined,
      actionableOnly: !opts.allFindings,
    });

    const format = opts.format || 'pretty';

    if (report.comparison && format !== 'json') {
      const c = report.comparison;
      process.stderr.write(
        `Comparison: +${c.newCount} new, -${c.fixedCount} fixed, ${c.unchangedCount} unchanged\n`,
      );
    }

    if (opts.writeBaseline) {
      const saved = writeBaseline(opts.writeBaseline, report);
      process.stderr.write(`Baseline saved: ${saved.path} (${saved.count} fingerprints)\n`);
    }

    const rendered = formatReport(report, format, {
      color: shouldUseColor(opts.noColor),
      quiet: opts.quiet,
    });

    if (opts.output) {
      const outPath = path.resolve(opts.output);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, rendered, 'utf8');
      process.stderr.write(
        `Report written to ${outPath} (${format}, ${report.stats.totalFindings} findings, score ${report.stats.score}/100 ${report.stats.grade})\n`,
      );
    } else {
      process.stdout.write(rendered);
    }

    const failOn = opts.failOn !== undefined ? opts.failOn : 'high';
    return shouldFail(report, failOn, {
      maxFindings: opts.maxFindings,
      failOnNew: opts.failOnNew,
    }) ? 1 : 0;
  } catch (err) {
    process.stderr.write(`sinkhound error: ${err.message}\n`);
    return 2;
  }
}
