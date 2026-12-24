# Sinkhound

> Hunt down dangerous sinks, injection flaws, misconfigurations, and leaked secrets across your entire source code — with **zero dependencies**.

[![npm version](https://img.shields.io/npm/v/sinkhound?color=38bdf8&style=flat-square)](https://www.npmjs.com/package/sinkhound)
[![license](https://img.shields.io/npm/l/sinkhound?color=22c55e&style=flat-square)](./LICENSE)
[![dependencies](https://img.shields.io/badge/dependencies-0-22c55e?style=flat-square)](#why-sinkhound)
[![node](https://img.shields.io/node/v/sinkhound?color=38bdf8&style=flat-square)](https://nodejs.org)
[![Repository Views](https://komarev.com/ghpvc/?username=chetanngavali&repo=sinkhound&label=Repository%20Views&color=0e75b6)](https://github.com/chetanngavali/sinkhound)

Sinkhound is a fast, lightweight, multi-language static security scanner (SAST + secret scanner) built purely on Node.js built-ins. Point it at any repository and get actionable findings mapped to **CWE** and **OWASP Top 10 (2021)**, complete with lightweight **taint-flow hints**, **Shannon entropy secret verification**, **inline suppressions**, **baselines**, **SARIF 2.1.0**, and a standalone **interactive HTML dashboard**.

---

## Why Sinkhound?

- **Zero dependencies** — installs instantaneously, zero supply-chain surface area.
- **78 built-in security rules** covering Secrets, Injection (SQLi, NoSQLi, Command, XSS, SSTI, ReDoS), Web/Auth, Crypto/TLS, Filesystem/Path Traversal, Deserialization/XXE, IaC (Dockerfile, Kubernetes, Terraform), Supply Chain (GitHub Actions, `curl | bash`), and Memory Safety.
- **Multi-language scanning** — JavaScript, TypeScript, Python, PHP, Go, Java, Ruby, C/C++, Rust, Shell, HTML, YAML, Dockerfile, Terraform, and `.env` files.
- **Taint-flow hints** — tracks untrusted input sources (`req.query`, `req.body`, `request.args`, `$_GET`, `os.Args`, etc.) across variable assignments and highlights when tainted data reaches a dangerous sink.
- **Low-noise secret detection** — uses Shannon entropy and placeholder filtering to reduce false positives, **scans comments** (because leaked keys in comments are still real leaks), and **masks secret values by default** so CI logs never re-leak credentials.
- **6 report formats** — `pretty` (ANSI terminal with code frames & 0–100 security score), `json`, `sarif` (GitHub Code Scanning), `html` (zero-CDN interactive dark dashboard), `markdown` (PR comments), and `compact`.
- **Legacy-repo friendly** — `--write-baseline` / `--baseline` lets you adopt Sinkhound gradually and only fail CI on *new* vulnerabilities.

---

## Quick Start

Run directly with `npx` (no installation needed):

```bash
npx sinkhound .
```

Or install globally:

```bash
npm install -g sinkhound
sinkhound ./my-project
```

Or add it as a devDependency:

```bash
npm install --save-dev sinkhound
```

---

## CLI Usage

```bash
sinkhound [path] [options]
sinkhound init                  # Create starter .sinkhoundrc.json
sinkhound rules                 # List all 78 built-in security rules
sinkhound explain <RULE_ID>     # Deep dive with CWE/OWASP + bad/good examples
```

### Common Examples

```bash
# Scan current repository (fails exit code 1 on high/critical findings)
sinkhound .

# Fail on medium severity or above
sinkhound ./src --fail-on medium

# Export standalone interactive HTML security dashboard
sinkhound . --format html --output sinkhound-report.html

# Export SARIF 2.1.0 for GitHub Code Scanning / VS Code SARIF Viewer
sinkhound . --format sarif --output results.sarif

# Export machine-readable JSON
sinkhound . --json --output report.json

# Filter by category or specific rule IDs
sinkhound . --category secrets,injection
sinkhound . --rule INJ-001,SEC-009

# Baseline workflow for existing repos
sinkhound . --write-baseline .sinkhound-baseline.json
sinkhound . --baseline .sinkhound-baseline.json

# Explain any rule with vulnerable vs. safe examples
sinkhound explain INJ-001
```

### Options

| Flag | Description |
| :--- | :--- |
| `-f, --format <fmt>` | `pretty` (default), `json`, `sarif`, `html`, `markdown`, `compact` |
| `--json` | Shortcut for `--format json` |
| `-o, --output <file>` | Write formatted report to a file |
| `-s, --min-severity <lvl>` | Minimum severity to display: `info`, `low`, `medium`, `high`, `critical` |
| `--fail-on <lvl>` | Exit code `1` when finding `>=` level, or `none` (default: `high`) |
| `-c, --category <cat>` | Filter by category (comma-separated or repeatable) |
| `--rule <ID>` | Run only specific rule ID(s) |
| `--exclude-rule <ID>` | Skip specific rule ID(s) |
| `-e, --exclude <glob>` | Exclude glob pattern (repeatable) |
| `--config <file>` | Path to custom JSON config |
| `--baseline <file>` | Ignore findings already recorded in a baseline JSON |
| `--write-baseline <file>` | Save current finding fingerprints to a baseline JSON |
| `--no-gitignore` | Ignore `.gitignore` rules while walking files |
| `--show-secrets` | Show raw matched secrets instead of masked previews |
| `--no-color` | Disable ANSI colors |
| `-q, --quiet` | Print summary and score only |
| `-v, --version` | Print version |
| `-h, --help` | Print help |

---

## Inline Suppressions

Silence a reviewed false positive directly in code:

```js
// sinkhound-ignore-next-line INJ-005
eval('1 + 1');

// Or suppress all rules on the same line:
const token = demoValue; // sinkhound-ignore
```

Works with `//`, `#`, `/* */`, and `<!-- -->` comments.

---

## Configuration (`.sinkhoundrc.json`)

Generate a starter config with `sinkhound init`:

```json
{
  "minSeverity": "low",
  "failOn": "high",
  "format": "pretty",
  "useGitignore": true,
  "showSecrets": false,
  "exclude": [
    "**/*.test.js",
    "**/*.spec.ts",
    "test/fixtures/**"
  ],
  "excludeRules": [],
  "categories": []
}
```

---

## Programmatic API (ESM)

```js
import { scan, formatReport, getRuleById } from 'sinkhound';

const report = scan('./src', {
  minSeverity: 'medium',
  exclude: ['**/*.test.js'],
});

console.log(`Score: ${report.stats.score}/100 (${report.stats.grade})`);
console.log(`Findings: ${report.stats.totalFindings}`);

const html = formatReport(report, 'html');
const sarif = formatReport(report, 'sarif');
const rule = getRuleById('INJ-001');
```

---

## Rule Categories (78 Rules)

| Category | Examples |
| :--- | :--- |
| **secrets** | AWS keys, GitHub/Slack/Stripe/Google/AI/npm tokens, SendGrid/Twilio, private keys, JWTs, DB URIs, entropy-verified assignments, `.env` leaks |
| **injection** | SQLi (JS/TS/Py/Go/Java/PHP/Ruby), NoSQL `$where`, OS command injection, `eval`/`new Function`/`node:vm`, XSS (`innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `document.write`), SSTI, dynamic ReDoS |
| **web** | SSRF, Open Redirect, Prototype Pollution, CORS wildcard, insecure cookies, JWT `none`/bypass, Mass Assignment, CSRF disabled, `postMessage('*')`, nested-quantifier ReDoS, debug mode |
| **crypto** | MD5/SHA-1, DES/RC4/ECB, deprecated `createCipher`, disabled TLS verification, `Math.random()` in auth contexts, static IV/salt, SSLv3/TLS 1.0/1.1 |
| **filesystem** | Path traversal (JS/TS/Python), Zip Slip, `chmod 0777/0666`, predictable `/tmp` files, PHP LFI/RFI |
| **deserialization** | `pickle.loads`, unsafe `yaml.load`, PHP `unserialize`, Java `ObjectInputStream`, `node-serialize`, XXE |
| **supply-chain** | `curl \| bash`, GitHub Actions `${{ github.event.* }}` script injection |
| **iac** | Dockerfile `:latest`, `USER root`, `ADD http`, Kubernetes/Compose `privileged: true` / `runAsUser: 0`, Terraform `0.0.0.0/0` |
| **memory** | Unsafe C/C++ buffer functions (`gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`) |

---

## GitHub Actions Example

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  sinkhound:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npx sinkhound . --format sarif --output sinkhound.sarif --fail-on high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: sinkhound.sarif
```

---

## Publishing to npm

Before publishing your first release:

1. Check live name availability:
   ```bash
   npm view sinkhound
   ```
2. Update `author`, `repository`, `bugs`, and `homepage` in `package.json` (and `informationUri` in `src/reporters/sarif.js`).
3. Log in and publish:
   ```bash
   npm login
   npm pack --dry-run
   npm publish --access public
   ```

---

## License

[MIT](./LICENSE)
