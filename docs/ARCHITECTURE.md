# Sinkhound Architecture

## 1. Introduction

Sinkhound is a lightweight, multi-language Static Application Security Testing (SAST) and secret-scanning tool developed using Node.js.

Its architecture is designed to provide security analysis capabilities with minimal runtime dependencies, straightforward installation, and integration into developer workflows.

The scanner identifies potentially dangerous code patterns, exposed credentials, insecure configurations, and other application security weaknesses.

Sinkhound combines rule-based static analysis, secret detection, lightweight taint-flow hints, vulnerability classification, and structured security reporting.

## 2. Architectural Objectives

The architecture follows these primary objectives:

- Lightweight execution with zero runtime dependencies.
- Modular and maintainable security detection logic.
- Support for multiple programming languages and file formats.
- Consistent vulnerability classification.
- Actionable and structured security findings.
- Configurable scanning behaviour.
- Secure handling of detected secrets.
- Integration with local development and CI/CD environments.
- Extensible architecture for future security analysis capabilities.

## 3. High-Level Architecture

The logical scanning pipeline consists of the following stages:

```text
                 TARGET REPOSITORY
                        |
                        v
                 FILE DISCOVERY
                        |
                        v
                FILE ELIGIBILITY
                        |
                        v
                SECURITY ANALYSIS
                        |
          +-------------+-------------+
          |             |             |
          v             v             v
      RULE ENGINE   SECRET ENGINE   TAINT ANALYSIS
          |             |             |
          +-------------+-------------+
                        |
                        v
                FINDING NORMALIZATION
                        |
                        v
               SUPPRESSION HANDLING
                        |
                        v
                 BASELINE HANDLING
                        |
                        v
                 REPORT GENERATION
                        |
       +--------+-------+-------+--------+
       |        |       |       |        |
       v        v       v       v        v
     Pretty    JSON   SARIF    HTML   Markdown
                        |
                     Compact
```

This diagram describes the intended logical flow. Exact execution order and module boundaries should be verified against the implementation.

## 4. Core Components

### 4.1 Command-Line Interface

The CLI provides the primary interface for running security scans and managing scanner operations.

Responsibilities include:

- Accepting target paths.
- Processing command-line arguments.
- Initializing configurations.
- Selecting security rules.
- Applying severity filters.
- Managing output formats.
- Controlling scan failure thresholds.
- Displaying scanner results.

Documented commands include:

```bash
sinkhound .
sinkhound init
sinkhound rules
sinkhound explain INJ-001
```

### 4.2 File Discovery Engine

The file discovery component identifies eligible files within the target repository.

Its responsibilities include:

- Traversing repository directories.
- Identifying supported file types.
- Respecting configured exclusions.
- Supporting `.gitignore` behaviour.
- Avoiding unnecessary file processing.

Supported file types include source code, configuration files, infrastructure definitions, shell scripts, and environment files.

### 4.3 Security Rule Engine

The rule engine executes built-in security checks against eligible source files.

Sinkhound currently documents 78 built-in security rules.

These rules cover:

- Secrets.
- Injection vulnerabilities.
- Web security.
- Cryptography.
- Filesystem security.
- Deserialization.
- Supply-chain security.
- Infrastructure as Code.
- Memory safety.

Each security rule should provide a consistent identification mechanism and relevant vulnerability classification.

### 4.4 Secret Detection Engine

The secret detection component identifies potentially exposed credentials and sensitive values.

Documented detection techniques include:

- Credential pattern matching.
- Shannon entropy analysis.
- Placeholder filtering.
- Assignment-based detection.
- Comment scanning.
- Secret masking.

Detected secret values are masked by default in reports.

### 4.5 Taint-Flow Analysis

Sinkhound provides lightweight taint-flow hints to identify potentially dangerous relationships between untrusted input and sensitive operations.

Examples of documented input sources include:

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

Potentially dangerous sinks include operations associated with:

- SQL execution.
- Operating-system command execution.
- Dynamic code execution.
- HTML rendering.
- Filesystem access.

The analysis helps identify suspicious data-flow patterns. Its findings should be validated against application-specific execution paths.

### 4.6 Suppression Engine

The suppression mechanism allows developers to exclude reviewed findings through inline source-code annotations.

Examples:

```javascript
// sinkhound-ignore-next-line INJ-005
eval('1 + 1');
```

```javascript
const value = example; // sinkhound-ignore
```

Supported annotation formats are documented for common programming-language comment styles.

### 4.7 Baseline Engine

Baseline functionality supports gradual adoption in repositories containing existing security findings.

Documented operations:

```bash
sinkhound . --write-baseline .sinkhound-baseline.json
```

```bash
sinkhound . --baseline .sinkhound-baseline.json
```

The baseline mechanism is intended to help teams focus on newly introduced findings.

### 4.8 Reporting Engine

The reporting component converts scanner findings into different output formats.

Supported formats:

| Format | Purpose |
|---|---|
| Pretty | Terminal security report |
| JSON | Machine-readable output |
| SARIF | Static analysis integration |
| HTML | Interactive security dashboard |
| Markdown | Documentation and PR reporting |
| Compact | Concise terminal output |

## 5. Supported Languages and File Types

Sinkhound documents support for:

- JavaScript
- TypeScript
- Python
- PHP
- Go
- Java
- Ruby
- C
- C++
- Rust
- Shell
- HTML
- YAML
- Dockerfile
- Terraform
- `.env` files

Detection capabilities and rule coverage may differ by language and file type.

## 6. Security Finding Classification

Security findings can include:

- Rule identifier.
- Finding title.
- Severity.
- CWE classification.
- OWASP classification.
- Affected file.
- Source location.
- Security explanation.
- Remediation guidance.

Severity categories:

| Severity | Meaning |
|---|---|
| Critical | Potentially severe security weakness |
| High | Significant security concern |
| Medium | Security weakness requiring attention |
| Low | Lower-impact security concern |
| Informational | Security-relevant observation |

A static detection should not automatically be interpreted as proof of exploitability.

## 7. Configuration Architecture

Sinkhound supports JSON-based configuration through `.sinkhoundrc.json`.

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

Configuration options allow developers to customize scanning behaviour and integrate the scanner into existing development workflows.

## 8. Programmatic Integration

Sinkhound provides a documented ESM API.

Example:

```javascript
import {
  scan,
  formatReport,
  getRuleById
} from 'sinkhound';

const report = scan('./src', {
  minSeverity: 'medium'
});

const html = formatReport(report, 'html');

const rule = getRuleById('INJ-001');
```

This interface enables integration into custom Node.js automation and development tools.

## 9. CI/CD Integration

Sinkhound supports integration with GitHub Actions.

A typical workflow:

1. Check out the target repository.
2. Configure the Node.js environment.
3. Execute the security scanner.
4. Generate a SARIF report.
5. Upload the report to GitHub Code Scanning where supported.
6. Apply configured security failure thresholds.

This enables security analysis to become part of the software development lifecycle.

## 10. Security Considerations

Sinkhound's architecture should account for the following security considerations:

- Avoid exposing real secrets in terminal output.
- Mask detected credentials by default.
- Treat scanned source code as untrusted input.
- Handle malformed files safely.
- Avoid unsafe HTML rendering in reports.
- Validate configuration inputs.
- Handle file-system access carefully.
- Avoid following symbolic links without appropriate safeguards.
- Ensure scanner errors do not expose sensitive information.
- Avoid introducing unnecessary runtime dependencies.

These are architectural security requirements and review considerations, not claims that every control has already been independently verified.

## 11. Performance Considerations

Sinkhound is designed to be lightweight and suitable for developer environments.

Important performance considerations include:

- Efficient repository traversal.
- Avoiding unnecessary file reads.
- Limiting processing of unsuitable files.
- Minimizing repeated analysis.
- Managing memory usage.
- Supporting large repositories.
- Keeping report generation efficient.

Actual performance characteristics should be established through reproducible benchmarks.

## 12. Extensibility

Future architectural improvements may include:

- More advanced AST-based analysis.
- Interprocedural taint analysis.
- Cross-file data-flow tracking.
- Additional language-specific analyzers.
- Custom security rule support.
- Improved confidence scoring.
- Additional infrastructure security checks.
- Enhanced vulnerability remediation guidance.

These improvements are potential development directions and should not be interpreted as currently implemented capabilities.

## 13. Technology Stack

| Technology | Responsibility |
|---|---|
| Node.js | Runtime |
| JavaScript | Implementation language |
| Native Node.js APIs | Core execution and file operations |
| npm | Package distribution |
| JSON | Configuration and structured reporting |
| SARIF 2.1.0 | Security result interchange |
| GitHub Actions | CI/CD integration |

## 14. Project Resources

**Source Repository**

https://github.com/chetanngavali/sinkhound

**npm Package**

https://www.npmjs.com/package/sinkhound

**License**

MIT

---

**Sinkhound — Find the weakness before attackers do.**

Built for developers. Designed for security.
