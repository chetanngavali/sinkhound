# 🐕 Sinkhound

### Lightweight. Dependency-Free. Security-Focused.

**Hunt down dangerous code, injection vulnerabilities, insecure configurations, and exposed secrets before they reach production.**

Sinkhound is an open-source, multi-language Static Application Security Testing (SAST) and secret-scanning tool built entirely on native Node.js capabilities.

<p align="center">
  <a href="https://www.npmjs.com/package/sinkhound">
    <img src="https://img.shields.io/npm/v/sinkhound?color=38bdf8&style=flat-square&label=npm" alt="npm version">
  </a>
  <a href="https://www.npmjs.com/package/sinkhound">
    <img src="https://img.shields.io/npm/dt/sinkhound?color=0ea5e9&style=flat-square&label=downloads" alt="npm downloads">
  </a>
  <a href="./LICENSE">
    <img src="https://img.shields.io/npm/l/sinkhound?color=22c55e&style=flat-square" alt="MIT License">
  </a>
  <a href="https://nodejs.org">
    <img src="https://img.shields.io/node/v/sinkhound?color=38bdf8&style=flat-square" alt="Node.js">
  </a>
  <a href="https://github.com/chetanngavali/sinkhound">
    <img src="https://img.shields.io/github/stars/chetanngavali/sinkhound?style=flat-square&color=eab308" alt="GitHub stars">
  </a>
  <a href="https://github.com/chetanngavali/sinkhound">
    <img src="https://komarev.com/ghpvc/?username=chetanngavali&repo=sinkhound&label=Repository%20Views&color=0e75b6&style=flat-square" alt="Repository views">
  </a>
</p>

<p align="center">
  <strong>81 Built-in Security Rules</strong> ·
  <strong>Evidence-Based Verification Engine (v2.0)</strong> ·
  <strong>6 Report Formats</strong> ·
  <strong>Zero Runtime Dependencies</strong>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/sinkhound">npm Package</a> ·
  <a href="https://github.com/chetanngavali/sinkhound">GitHub Repository</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#cli-reference">CLI Reference</a> ·
  <a href="#security-rules">Security Rules</a>
</p>

---

## Overview

Sinkhound helps developers and security engineers identify potentially dangerous code patterns and security weaknesses directly within source code repositories.

It combines static security rules, secret detection, lightweight taint-flow analysis, and infrastructure configuration checks into a single command-line security scanner.

The scanner produces actionable findings mapped to **Common Weakness Enumeration (CWE)** and **OWASP Top 10 (2021)**, with support for interactive HTML dashboards, SARIF 2.1.0, JSON, Markdown, and terminal reporting.

### Key Capabilities

- **Zero Runtime Dependencies:** Built using native Node.js modules, reducing third-party runtime dependency exposure.
- **81 Built-in Security Rules:** Covers secrets, injection, web security, cryptography, filesystem security, deserialization, infrastructure, supply chain, CI/CD, and memory safety.
- **Evidence-Based Verification Engine (v2.0):** Combines static detection, call-graph reachability (`REACHABLE` / `UNREACHABLE` / `UNKNOWN`), modular cross-file taint verification, C/C++ memory-safety checks, platform/sandbox boundary awareness, and unified classification (`confirmed`, `likely`, `needs-review`, `likely-false-positive`) with explicit conflict and missing-evidence tracking.
- **Multi-Language Analysis:** Scans JavaScript, TypeScript, Python, PHP, Go, Java, Ruby, C/C++, Rust, Shell, HTML, YAML, Dockerfile, Terraform, and `.env` files.
- **Syntax-Aware Filtering (JS/TS):** Uses a lightweight zero-dependency tokenizer to avoid false positives when dangerous call patterns appear inside string literals or template text.
- **Multi-Hop & Cross-File Taint Tracking:** Tracks untrusted input up to 5 hops within files with provenance chains, links tainted JS/TS callers to exported sink functions across relative imports, and recognizes common sanitizers to adjust confidence scoring.
- **Scan Comparison & Git-Diff Mode:** Diff findings between reports with `--compare <report.json>` and scan only modified/untracked files with `--changed-only`.
- **Secret Detection:** Uses Shannon entropy analysis and placeholder filtering to identify potentially exposed credentials.
- **Secret Masking:** Masks matched secret values by default to reduce accidental credential exposure in reports and CI logs.
- **Six Reporting Formats:** Supports Pretty, JSON, SARIF, HTML, Markdown, and Compact output.
- **Baseline Support:** Helps teams introduce security scanning into existing repositories while prioritizing newly introduced findings.
- **Inline Suppressions & Auditing:** Allows developers to suppress reviewed findings directly in source code while recording suppression details in report metadata.
- **CI/CD Integration:** Supports automated security scanning workflows through GitHub Actions.

---

## Why Sinkhound?

Modern applications are built using multiple languages, frameworks, dependencies, and infrastructure components. Security issues can appear anywhere in this development ecosystem.

Sinkhound aims to make static security analysis accessible without requiring a heavyweight scanning platform or external inference service.

| Capability | Description |
|---|---|
| Lightweight execution | Native Node.js implementation |
| Dependency footprint | Zero runtime dependencies |
| Rule coverage | 78 built-in security rules |
| Language coverage | 15+ languages and file types |
| Secret detection | Entropy-based analysis and pattern matching |
| Taint analysis | Lightweight source-to-sink hints |
| Vulnerability classification | CWE and OWASP mapping |
| Reporting | Six output formats |
| CI/CD | GitHub Actions integration |
| Adoption | Baseline and suppression support |

---

## Installation

Sinkhound is publicly available through the npm registry.

### Requirements

- Node.js 18 or newer
- npm

### Option 1: Run directly using npx

No global installation required.

```bash
npx sinkhound .
```

### Option 2: Install globally

```bash
npm install -g sinkhound
```

Verify installation:

```bash
sinkhound --version
sinkhound --help
```

Scan a repository:

```bash
sinkhound ./my-project
```

### Option 3: Install as a development dependency

```bash
npm install --save-dev sinkhound
```

---

## Quick Start

Run your first security scan:

```bash
sinkhound .
```

Sinkhound will inspect eligible files, execute applicable security rules, and generate a security report.

Example terminal output (illustrative):

```text
  SINKHOUND SECURITY SCANNER

  Target: ./my-project
  Files scanned: 248
  Rules executed: 78

  SECURITY SUMMARY

  Critical:  1
  High:      3
  Medium:    5
  Low:       2
  Info:      1

  Total findings: 12

  Security Score: 68/100

  Scan completed.
```

Actual results depend on the scanned repository.

---

## CLI Reference

### Available Commands

```bash
sinkhound [path] [options]

sinkhound init
sinkhound rules
sinkhound explain <RULE_ID>
```

| Command | Description |
|---|---|
| `sinkhound .` | Scan current directory |
| `sinkhound ./src` | Scan a specific directory |
| `sinkhound init` | Generate starter configuration |
| `sinkhound rules` | List built-in security rules |
| `sinkhound explain <RULE_ID>` | Explain a security rule |

### Common Examples

**1. Scan the current repository**

```bash
sinkhound .
```

**2. Scan with medium severity threshold**

```bash
sinkhound ./src --fail-on medium
```

**3. Generate an interactive HTML report**

```bash
sinkhound . --format html --output sinkhound-report.html
```

**4. Generate SARIF output**

```bash
sinkhound . --format sarif --output results.sarif
```

**5. Generate JSON output**

```bash
sinkhound . --json --output report.json
```

**6. Scan selected categories**

```bash
sinkhound . --category secrets,injection
```

**7. Scan specific rules**

```bash
sinkhound . --rule INJ-001,SEC-009
```

**8. Exclude specific rules**

```bash
sinkhound . --exclude-rule INJ-001
```

**9. Generate a security baseline**

```bash
sinkhound . --write-baseline .sinkhound-baseline.json
```

**10. Scan using an existing baseline**

```bash
sinkhound . --baseline .sinkhound-baseline.json
```

**11. Explain a security rule**

```bash
sinkhound explain INJ-001
```

---

## CLI Reference

| Option | Description |
|---|---|
| `-f, --format <fmt>` | Output format: pretty, json, sarif, html, markdown, compact |
| `--json` | Shortcut for JSON output |
| `-o, --output <file>` | Save report to a file |
| `-s, --min-severity <lvl>` | Minimum severity: info, low, medium, high, critical |
| `--fail-on <lvl>` | Set the severity threshold for failing the scan |
| `-c, --category <cat>` | Filter by security category |
| `--rule <ID>` | Run selected rule IDs |
| `--exclude-rule <ID>` | Exclude selected rule IDs |
| `-e, --exclude <glob>` | Exclude matching file patterns |
| `--config <file>` | Use a custom JSON configuration |
| `--baseline <file>` | Compare against an existing baseline |
| `--write-baseline <file>` | Generate a baseline |
| `--no-gitignore` | Ignore `.gitignore` rules |
| `--show-secrets` | Display unmasked secret values |
| `--no-color` | Disable terminal colors |
| `-q, --quiet` | Display summary and score only |
| `-v, --version` | Display installed version |
| `-h, --help` | Display help |

**Security note:** `--show-secrets` can expose credentials in terminal output and generated reports. Use it only in controlled environments.

---

## Security Rules

Sinkhound currently includes **78 built-in security rules** organized into nine security categories.

| Category | Security Coverage |
|---|---|
| Secrets | Cloud credentials, API keys, access tokens, private keys, JWTs, database URIs, `.env` exposure, entropy-based detection |
| Injection | SQL injection, NoSQL injection, command injection, XSS, SSTI, dynamic ReDoS and unsafe code execution |
| Web Security | SSRF, open redirects, prototype pollution, CORS misconfiguration, insecure cookies, JWT weaknesses, mass assignment and CSRF configuration |
| Cryptography | Weak hashing, insecure encryption, deprecated crypto APIs, disabled TLS verification, insecure randomness and static IV/salt |
| Filesystem | Path traversal, Zip Slip, insecure permissions, predictable temporary files, PHP LFI/RFI |
| Deserialization | Unsafe Python pickle, YAML loading, PHP unserialize, Java ObjectInputStream, node-serialize and XXE |
| Supply Chain | Unsafe shell installation patterns, GitHub Actions expression injection |
| Infrastructure as Code | Dockerfile security, Kubernetes security contexts, privileged containers, insecure Terraform network configurations |
| Memory Safety | Unsafe C/C++ buffer functions including `gets`, `strcpy`, `strcat`, `sprintf`, and `vsprintf` |

### Security Classification

Findings are classified using severity levels:

- Critical
- High
- Medium
- Low
- Informational

Findings can also include CWE identifiers and OWASP Top 10 mappings where applicable.

### Taint-Flow Analysis

Sinkhound provides lightweight taint-flow hints to help identify potential unsafe data flows.

Example input sources:

```javascript
req.query
req.body
```

```python
request.args
```

```php
$_GET
```

```go
os.Args
```

The analysis looks for relationships between untrusted input, variable assignments, and potentially dangerous operations.

These findings are static-analysis indicators and should be validated in the context of the application's actual execution flow.

---

## Secret Detection

Credential exposure is one of the major security risks in application development.

Sinkhound includes secret-scanning capabilities designed to identify potentially exposed credentials across source files.

Detection mechanisms include:

- API key pattern matching
- Cloud credential detection
- GitHub and other platform token patterns
- Private key detection
- JWT detection
- Database connection strings
- Shannon entropy analysis
- Placeholder and example-value filtering
- Comment scanning
- Default secret masking

Secret masking is enabled by default to reduce accidental credential disclosure in CI/CD logs and reports.

---

## Inline Suppressions

Developers can suppress reviewed findings directly within source code.

### Suppress the next line

```javascript
// sinkhound-ignore-next-line INJ-005
eval('1 + 1');
```

### Suppress all rules on a line

```javascript
const token = demoValue; // sinkhound-ignore
```

Supported comment styles include:

- JavaScript and TypeScript: `//`, `/* */`
- Python and Shell: `#`
- HTML: `<!-- -->`

Suppressions should be reviewed periodically to ensure legitimate security issues are not permanently ignored.

---

## Configuration

Generate a starter configuration:

```bash
sinkhound init
```

Configuration file:

`.sinkhoundrc.json`

Example:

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

This configuration can be customized according to your development and CI/CD requirements.

---

## Reporting

Sinkhound supports six reporting formats.

| Format | Purpose |
|---|---|
| Pretty | Colored terminal output, code frames and security score |
| JSON | Machine-readable security findings |
| SARIF | Integration with GitHub Code Scanning and SARIF viewers |
| HTML | Standalone interactive security dashboard |
| Markdown | Documentation and pull request reporting |
| Compact | Concise terminal output |

### HTML Security Dashboard

Generate a standalone report:

```bash
sinkhound . --format html --output sinkhound-report.html
```

The HTML report is designed to provide an interactive view of security findings without requiring external CDN resources.

### SARIF Integration

```bash
sinkhound . --format sarif --output results.sarif
```

SARIF output uses the Static Analysis Results Interchange Format 2.1.0 specification.

---

## Programmatic API

Sinkhound also exposes a JavaScript API for integration into other development tools and automation workflows.

### ESM Example

```javascript
import {
  scan,
  formatReport,
  getRuleById
} from 'sinkhound';

const report = scan('./src', {
  minSeverity: 'medium',
  exclude: ['**/*.test.js']
});

console.log(
  `Score: ${report.stats.score}/100`
);

console.log(
  `Findings: ${report.stats.totalFindings}`
);

const html = formatReport(report, 'html');

const sarif = formatReport(report, 'sarif');

const rule = getRuleById('INJ-001');
```

---

## GitHub Actions Integration

Sinkhound can be integrated into GitHub Actions to automate static security scanning during development.

Create:

`.github/workflows/sinkhound.yml`

```yaml
name: Sinkhound Security Scan

on:
  push:
    branches:
      - main
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  security-scan:
    name: Static Security Analysis
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: 20

      - name: Run Sinkhound
        run: |
          npx --yes sinkhound . \
            --format sarif \
            --output sinkhound.sarif \
            --fail-on high

      - name: Upload SARIF results
        if: always() && hashFiles('sinkhound.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sinkhound.sarif
```

This workflow demonstrates automated scanning and SARIF upload. GitHub Code Scanning availability depends on repository eligibility and configuration.

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Node.js | Runtime environment |
| JavaScript | Core implementation |
| Native Node.js APIs | File handling and scanner execution |
| npm | Package distribution |
| SARIF 2.1.0 | Standardized security reporting |
| GitHub Actions | CI/CD integration |
| JSON | Configuration and structured reports |

---

## Project Structure

```text
sinkhound/
│
├── .github/
│   └── workflows/
│
├── bin/
│
├── src/
│
├── test/
│
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── README.md
└── package.json
```

---

## Development

Clone the repository:

```bash
git clone https://github.com/chetanngavali/sinkhound.git

cd sinkhound
```

Install development dependencies:

```bash
npm install
```

Run tests:

```bash
npm test
```

Run Sinkhound against its own repository:

```bash
npm run scan:self
```

Verify package contents:

```bash
npm run pack:check
```

---

## Roadmap

Sinkhound is intended to evolve into a more comprehensive developer-focused application security analysis tool.

Planned areas of development include:

- [ ] Improved AST-based static analysis
- [ ] Advanced interprocedural taint analysis
- [ ] Cross-file data-flow analysis
- [ ] Improved false-positive reduction
- [ ] Expanded security rule coverage
- [ ] Additional cloud security checks
- [ ] Container and Kubernetes security analysis
- [ ] Dependency vulnerability intelligence
- [ ] Performance benchmarking
- [ ] Enhanced security reporting
- [ ] Broader CI/CD integrations
- [ ] Improved developer remediation guidance

The roadmap represents development goals, not necessarily currently implemented functionality.

---

## Contributing

Contributions, bug reports, security rule improvements, and feature suggestions are welcome.

To contribute:

1. Fork the repository.
2. Create a feature branch.
3. Implement your changes.
4. Add appropriate tests.
5. Run the test suite.
6. Submit a pull request with a clear description.

Please include reproducible examples when reporting scanner issues or false positives.

---

## Security Disclosure

If you discover a security vulnerability in Sinkhound itself, please report it responsibly.

Avoid publicly disclosing exploitable details before the issue has been investigated and addressed.

See the repository's security policy for reporting instructions:

https://github.com/chetanngavali/sinkhound/security

---

## License

Sinkhound is distributed under the **MIT License**.

See [LICENSE](./LICENSE) for details.

---

## Project Links

| Resource | Link |
|---|---|
| GitHub Repository | https://github.com/chetanngavali/sinkhound |
| npm Package | https://www.npmjs.com/package/sinkhound |
| npm Installation | `npm install -g sinkhound` |
| Issue Tracker | https://github.com/chetanngavali/sinkhound/issues |
| License | MIT |

---

<p align="center">
  <strong>Sinkhound — Find the weakness before attackers do.</strong>
  <br><br>
  Built for developers. Designed for security.
  <br><br>
  <a href="https://github.com/chetanngavali/sinkhound">GitHub</a>
  &nbsp; · &nbsp;
  <a href="https://www.npmjs.com/package/sinkhound">npm</a>
</p>
