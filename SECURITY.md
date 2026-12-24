# Security Policy

## Overview

Security is a core priority of the Sinkhound project.

Sinkhound is an open-source Static Application Security Testing (SAST) and secret-scanning tool. We take security vulnerabilities affecting the scanner, its source code, package distribution, and development infrastructure seriously.

We appreciate responsible security research and encourage security researchers, developers, and community members to report potential vulnerabilities.

## Supported Versions

Security fixes are prioritized for actively maintained releases.

| Version | Security Support |
|---|---|
| Latest stable release | Supported |
| Previous releases | Best effort |
| End-of-life releases | Not supported |

Users are encouraged to upgrade to the latest stable version available through npm.

Check the latest release:

https://www.npmjs.com/package/sinkhound

## Reporting a Vulnerability

If you discover a potential security vulnerability in Sinkhound, please report it privately rather than publishing technical details in a public GitHub issue.

### Official Reporting Channel

Use GitHub's private vulnerability reporting facility:

https://github.com/chetanngavali/sinkhound/security/advisories/new

If private vulnerability reporting is unavailable, contact the project maintainer through an appropriate private GitHub communication channel before sharing sensitive technical details.

### Information to Include

Please provide as much of the following information as possible:

1. Vulnerability title and summary.
2. Affected Sinkhound version.
3. Vulnerability category.
4. Technical description of the issue.
5. Steps to reproduce the vulnerability.
6. Proof of concept, if safely available.
7. Potential security impact.
8. Suggested remediation, if known.
9. Relevant environment information.

Clear and reproducible reports help us investigate and resolve security issues efficiently.

## Vulnerability Categories

We welcome responsible reports involving:

- Remote code execution.
- Command injection.
- Path traversal.
- Arbitrary file access.
- Unsafe file handling.
- Secret or credential exposure.
- Insecure report generation.
- HTML injection and cross-site scripting.
- Denial-of-service vulnerabilities.
- Dependency and package supply-chain risks.
- Insecure configuration handling.
- CLI argument handling weaknesses.
- Vulnerabilities in the programmatic API.
- GitHub Actions and CI/CD security weaknesses.
- Other security issues affecting Sinkhound or its distribution.

Reports should demonstrate a realistic security impact rather than simply identify a theoretical weakness.

## Responsible Disclosure Guidelines

We ask security researchers to:

- Avoid accessing, modifying, or deleting data that does not belong to them.
- Avoid testing against systems without authorization.
- Avoid disrupting npm, GitHub, or other third-party services.
- Avoid publishing credentials, tokens, or private information.
- Avoid destructive testing or unnecessary service disruption.
- Allow maintainers reasonable time to investigate and address reported vulnerabilities.
- Coordinate public disclosure with maintainers.

Please do not publicly disclose an unpatched vulnerability or its exploit details without appropriate coordination.

## Our Response Process

When a security report is received, maintainers will aim to:

1. Review the submitted report.
2. Assess its validity and potential impact.
3. Reproduce the issue where possible.
4. Determine affected versions and components.
5. Develop and test an appropriate fix.
6. Release a security update when applicable.
7. Coordinate disclosure with the reporting researcher.

Response and remediation timelines depend on the severity, complexity, and reproducibility of the issue.

We cannot guarantee a fixed response time.

## Security Updates

Security fixes and relevant updates will be communicated through appropriate project channels, which may include:

- GitHub Security Advisories.
- GitHub releases.
- CHANGELOG.md.
- npm package updates.

Users should regularly check for new releases and update their installations.

## Scope and Limitations

This policy covers vulnerabilities affecting:

- Sinkhound source code.
- Published Sinkhound npm packages.
- Scanner execution and file handling.
- Security analysis and reporting components.
- Project-controlled CI/CD workflows.
- Project-controlled distribution and development infrastructure.

Security findings reported by Sinkhound against third-party applications should be reported to the respective application owners, following their disclosure policies.

Sinkhound is a static security analysis tool. Its findings are not guaranteed to represent confirmed exploitable vulnerabilities, and scanner limitations or false positives should be distinguished from vulnerabilities in Sinkhound itself.

## Recognition

We appreciate researchers and contributors who responsibly help improve Sinkhound's security.

Recognition for valid reports may be provided at the maintainers' discretion, subject to the researcher's preferences and responsible disclosure practices.

No monetary bug bounty is promised under this policy.

## Contact and Reporting

**GitHub Repository:**

https://github.com/chetanngavali/sinkhound

**Private Security Vulnerability Reporting:**

https://github.com/chetanngavali/sinkhound/security/advisories/new

**npm Package:**

https://www.npmjs.com/package/sinkhound

---

**Sinkhound — Find the weakness before attackers do.**

Built for developers. Designed for security.
