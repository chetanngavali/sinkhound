# CLI Reference

## Usage

```bash
sinkhound [path] [options]
sinkhound init
sinkhound hook install
sinkhound rules
sinkhound explain <RULE_ID>
```

## Subcommands

| Command | Description |
| :--- | :--- |
| `sinkhound [path]` | Scan a file or directory (defaults to `.`). |
| `sinkhound init` | Create a starter `.sinkhoundrc.json` configuration file. |
| `sinkhound hook install` | Install a Git pre-commit hook scanning `--changed-only --fail-on high`. |
| `sinkhound rules` | List all 81 built-in security rules. |
| `sinkhound explain <RULE_ID>` | Show description, CWE/OWASP mapping, remediation, and bad/good examples. |

## Options

| Flag | Description |
| :--- | :--- |
| `-f, --format <fmt>` | Output format: `pretty`, `json`, `sarif`, `html`, `markdown`, `compact` (default: `pretty`). |
| `--json` | Shortcut for `--format json`. |
| `-o, --output <file>` | Write formatted report to a file. |
| `-s, --min-severity <lvl>` | Minimum severity to report: `info`, `low`, `medium`, `high`, `critical`. |
| `--fail-on <lvl>` | Exit `1` if any finding is `>= <lvl>`, or `none` (default: `high`). |
| `-c, --category <cat>` | Filter rules by category (repeatable or comma-separated). |
| `--rule <ID>` | Run only the specified rule ID(s). |
| `--exclude-rule <ID>` | Skip the specified rule ID(s). |
| `-e, --exclude <glob>` | Exclude path glob pattern (repeatable). |
| `--config <file>` | Load a custom config JSON file. |
| `--baseline <file>` | Suppress findings whose fingerprints match the baseline JSON. |
| `--write-baseline <file>` | Save current finding fingerprints to a baseline JSON file. |
| `--compare <file>` | Diff current findings against a previous JSON report (`new`, `fixed`, `unchanged`). |
| `--changed-only` | Scan only modified and untracked files in Git. |
| `--ignore-tests` | Ignore findings inside test/spec directories and `*.test.*` / `*.spec.*` files. |
| `--max-findings <n>` | Exit `1` if total finding count exceeds `<n>`. |
| `--fail-on-new` | With `--compare`, exit `1` only on newly introduced findings meeting `--fail-on`. |
| `--no-gitignore` | Do not respect `.gitignore` rules. |
| `--show-secrets` | Display raw matched secret values instead of masked previews. |
| `--no-color` | Disable ANSI terminal colors. |
| `-q, --quiet` | Summary-only output (for `pretty` format). |
| `-v, --version` | Print Sinkhound version. |
| `-h, --help` | Print help text. |

## Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Scan completed and passed policy gates. |
| `1` | Scan completed and violated `--fail-on`, `--fail-on-new`, or `--max-findings`. |
| `2` | Invalid arguments, missing target/file, or runtime error. |

## Common Examples

```bash
# Scan Sinkhound itself (excluding rules & test fixtures)
npx sinkhound . --exclude test --exclude src/rules --fail-on high

# Generate an interactive HTML dashboard
npx sinkhound . --format html --output sinkhound-report.html

# Compare against a previous scan and fail only on new high/critical issues
npx sinkhound . --compare prev.json --fail-on-new --fail-on high
```
