# Contributing to Sinkhound

Thank you for your interest in contributing to **Sinkhound**!

Sinkhound is an open-source, lightweight, multi-language Static Application Security Testing (SAST) and secret-scanning tool designed to help developers identify potentially dangerous code patterns, security vulnerabilities, misconfigurations, and exposed credentials.

We welcome contributions from developers, cybersecurity researchers, security engineers, and open-source enthusiasts.

Whether you are fixing a bug, improving an existing security rule, adding language support, enhancing documentation, or proposing a new feature, your contribution is valuable.

---

## 1. Ways to Contribute

You can contribute to Sinkhound in several ways:

- Report bugs and unexpected scanner behaviour.
- Improve existing security detection rules.
- Develop new security rules.
- Reduce false positives and false negatives.
- Improve taint-flow analysis.
- Enhance secret detection.
- Improve performance and reliability.
- Add or improve automated tests.
- Improve CLI functionality and reporting.
- Update documentation and examples.
- Suggest new features and improvements.

## 2. Before You Start

Before contributing:

1. Check existing GitHub issues to avoid duplicate work.
2. Read the project documentation.
3. Understand the existing implementation before modifying it.
4. Discuss major architectural changes through a GitHub issue first.
5. Ensure your proposed changes are relevant to the project's objectives.

## 3. Development Environment

### Requirements

- Node.js 18 or newer
- npm
- Git

### Clone the Repository

```bash
git clone https://github.com/chetanngavali/sinkhound.git
cd sinkhound
```

### Install Development Dependencies

```bash
npm install
```

### Run the Test Suite

```bash
npm test
```

### Run a Self-Scan

```bash
npm run scan:self
```

### Verify Package Contents

```bash
npm run pack:check
```

Please ensure the relevant checks pass before submitting your changes.

## 4. Contribution Workflow

Follow this workflow when contributing code.

### Step 1: Fork the Repository

Fork the official repository:

https://github.com/chetanngavali/sinkhound

### Step 2: Clone Your Fork

```bash
git clone https://github.com/YOUR_USERNAME/sinkhound.git
cd sinkhound
```

### Step 3: Create a Feature Branch

Use a descriptive branch name.

```bash
git checkout -b feature/your-feature-name
```

Examples:

```text
feature/new-security-rule
feature/improve-secret-detection
fix/scanner-error-handling
fix/false-positive-detection
docs/update-cli-reference
```

### Step 4: Implement Your Changes

- Follow the existing project structure.
- Keep implementations focused and maintainable.
- Avoid unnecessary dependencies.
- Preserve existing functionality.
- Add appropriate tests for new behaviour.
- Update documentation when necessary.

### Step 5: Run Tests

```bash
npm test
npm run scan:self
npm run pack:check
```

### Step 6: Commit Your Changes

Use clear and descriptive commit messages.

```bash
git add .
git commit -m "Add improved security detection"
```

### Step 7: Push Your Branch

```bash
git push origin feature/your-feature-name
```

### Step 8: Open a Pull Request

Submit a pull request to the official Sinkhound repository:

https://github.com/chetanngavali/sinkhound/pulls

Include:

- A clear description of your changes.
- The reason for the contribution.
- Relevant issue references.
- Testing performed.
- Screenshots or sample output when applicable.

## 5. Security Rule Contributions

Security detection rules are an important part of Sinkhound.

When contributing a new rule or modifying an existing one, please:

- Provide a unique and descriptive rule identifier.
- Explain the security weakness being detected.
- Include an appropriate CWE mapping where applicable.
- Include an OWASP mapping where applicable.
- Identify supported languages and file types.
- Provide vulnerable code examples.
- Provide secure code examples.
- Include positive detection tests.
- Include negative tests to prevent false positives.
- Document known limitations.

Rules should identify meaningful security risks rather than simply flagging code without sufficient context.

## 6. Code Quality Guidelines

Please follow these principles:

- Write readable and maintainable JavaScript.
- Use consistent naming conventions.
- Prefer native Node.js functionality.
- Avoid adding runtime dependencies without a strong technical justification.
- Handle errors appropriately.
- Avoid unnecessary performance overhead.
- Do not introduce hardcoded credentials or sensitive information.
- Keep changes compatible with the supported Node.js runtime.
- Do not break existing public APIs or CLI behaviour without prior discussion.

## 7. Testing Requirements

Contributions should include appropriate tests.

Depending on the change, testing may include:

- Unit tests.
- Integration tests.
- Security rule tests.
- False-positive tests.
- Regression tests.
- CLI tests.
- Reporting tests.
- Cross-platform compatibility tests.

For security rules, test both vulnerable and secure examples.

A pull request should not knowingly introduce failing tests or regressions.

## 8. Documentation

Update documentation whenever your contribution changes:

- CLI commands or options.
- Configuration settings.
- Security rules.
- API behaviour.
- Installation requirements.
- Reporting formats.
- Supported languages.
- Development workflows.

Documentation should accurately describe implemented functionality.

## 9. Responsible Security Research

Sinkhound is a cybersecurity project. We encourage responsible security research and ethical development.

Contributions must:

- Focus on legitimate security testing and defensive development.
- Avoid introducing malicious functionality.
- Avoid including real credentials or private information in test fixtures.
- Use safe and controlled vulnerability examples.
- Follow responsible vulnerability disclosure practices.

For vulnerabilities affecting Sinkhound itself, follow the project's security reporting policy.

## 10. Pull Request Review

All contributions are subject to review.

Maintainers may request:

- Code improvements.
- Additional tests.
- Documentation updates.
- Changes to security detection logic.
- Clarification of technical decisions.

Submitting a pull request does not guarantee acceptance or immediate merging.

## 11. Community Expectations

Please communicate respectfully and constructively.

We expect contributors to:

- Be respectful toward other developers.
- Provide useful technical feedback.
- Accept constructive criticism.
- Avoid harassment and discriminatory behaviour.
- Focus discussions on improving the project.

## 12. Questions and Support

For project questions, bug reports, feature suggestions, and development discussions, visit:

**GitHub Repository:**  
https://github.com/chetanngavali/sinkhound

**Issue Tracker:**  
https://github.com/chetanngavali/sinkhound/issues

**Pull Requests:**  
https://github.com/chetanngavali/sinkhound/pulls

---

## Thank You

Every meaningful contribution helps improve Sinkhound and strengthen the open-source application security ecosystem.

**Sinkhound — Find the weakness before attackers do.**

Built for developers. Designed for security.

