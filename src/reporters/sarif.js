import { RULES } from '../rules/index.js';

function mapSeverityToSarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function mapSeverityToScore(severity) {
  if (severity === 'critical') return '9.5';
  if (severity === 'high') return '7.5';
  if (severity === 'medium') return '5.0';
  if (severity === 'low') return '2.5';
  return '1.0';
}

/**
 * Format scan results as SARIF 2.1.0 for GitHub Code Scanning and IDE viewers.
 * @param {object} report
 */
export function formatSarif(report) {
  const sarifRules = RULES.map((rule) => ({
    id: rule.id,
    name: rule.title.replace(/[^a-zA-Z0-9]+/g, ''),
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.message },
    help: {
      text: `${rule.remediation}\n\nCWE: ${rule.cwe} | OWASP: ${rule.owasp}`,
      markdown: `**Remediation:** ${rule.remediation}\n\n- **CWE:** ${rule.cwe}\n- **OWASP:** ${rule.owasp}`,
    },
    defaultConfiguration: {
      level: mapSeverityToSarifLevel(rule.severity),
    },
    properties: {
      category: rule.category,
      severity: rule.severity,
      'security-severity': mapSeverityToScore(rule.severity),
      tags: ['security', rule.category, rule.cwe, rule.owasp].filter(Boolean),
    },
  }));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: mapSeverityToSarifLevel(f.severity),
    message: {
      text: f.tainted && f.taintSource
        ? `${f.message} (Taint flow: ${f.taintSource})`
        : f.message,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file.replace(/\\/g, '/'),
          },
          region: {
            startLine: f.line,
            startColumn: f.column,
            endLine: f.line,
            endColumn: Math.max(f.column + 1, f.endColumn),
            snippet: { text: f.snippet },
          },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: f.fingerprint,
    },
    properties: {
      cwe: f.cwe,
      owasp: f.owasp,
      severity: f.severity,
      confidence: f.confidence,
      tainted: f.tainted,
      crossFile: Boolean(f.crossFile),
      sanitized: Boolean(f.sanitized),
      ...(f.sanitizer ? { sanitizer: f.sanitizer } : {}),
      ...(Array.isArray(f.taintChain) && f.taintChain.length > 0 ? { taintChain: f.taintChain } : {}),
    },
  }));

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Sinkhound',
            version: report.version,
            informationUri: 'https://github.com/chetanngavali/sinkhound',
            rules: sarifRules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}
