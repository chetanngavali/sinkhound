# CI/CD & Reporting

## Reusable GitHub Action

Sinkhound includes a composite GitHub Action (`action.yml`):

```yaml
name: Security Scan
on: [pull_request, push]

permissions:
  contents: read
  security-events: write

jobs:
  sinkhound:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: Run Sinkhound
        uses: chetanngavali/sinkhound@v1.3.0
        with:
          path: '.'
          format: 'sarif'
          output: 'sinkhound-results.sarif'
          fail-on: 'high'
          ignore-tests: 'true'

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sinkhound-results.sarif
```

## Pre-Commit Integration

### Native Git hook

```bash
sinkhound hook install
```

### Python `pre-commit` framework

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/chetanngavali/sinkhound
    rev: v1.3.0
    hooks:
      - id: sinkhound
```

## Report Formats

| Format | Flag | Best For |
| :--- | :--- | :--- |
| Pretty | `--format pretty` | Local terminal output with code frames, taint chains, and score bar. |
| JSON | `--format json` | Automation, `--compare` baselines, and custom tooling. |
| SARIF 2.1.0 | `--format sarif` | GitHub Code Scanning and IDE viewers (includes `crossFile`, `sanitized`, `sanitizer`, `taintChain`). |
| HTML | `--format html` | Standalone dark interactive dashboard with search, filters, badges, and collapsible Suppression Audit. |
| Markdown | `--format markdown` | Pull request comments (includes comparison diff and Suppression Audit table). |
| Compact | `--format compact` | Dense one-line-per-finding CI logs. |
