# Pull Request

Thank you for contributing to **Sinkhound**!

Please complete the sections below so maintainers can review your changes efficiently.

## 1. Description

Provide a clear summary of what this pull request changes.

<!-- Explain what was changed and why. -->

## 2. Type of Change

Select the applicable option:

- [ ] Bug fix
- [ ] New security detection rule
- [ ] Improvement to an existing security rule
- [ ] New language or framework support
- [ ] Static analysis or taint analysis improvement
- [ ] Secret detection improvement
- [ ] CLI enhancement
- [ ] Reporting or dashboard improvement
- [ ] Performance or reliability improvement
- [ ] Documentation update
- [ ] Refactoring or code quality improvement
- [ ] Other

## 3. Related Issues

Link any related GitHub issues.

Closes #

Related to #

## 4. Technical Changes

Describe the implementation and affected components.

- **Files or modules changed:**
- **New functionality:**
- **Existing functionality modified:**
- **Dependencies added or removed:**
- **Configuration changes:**

If no changes apply to a field, write N/A.

## 5. Security Impact

Explain the security implications of this contribution.

- [ ] Introduces a new security detection capability.
- [ ] Improves vulnerability detection accuracy.
- [ ] Reduces false positives.
- [ ] Addresses a security vulnerability.
- [ ] Changes scanner execution or file handling.
- [ ] Changes secret detection or masking.
- [ ] Changes reporting or output handling.
- [ ] No direct security impact.

**Security considerations:**

<!-- Explain relevant security risks, limitations, and mitigations. -->

## 6. Security Rule Details

Complete this section when adding or modifying a security rule.

- **Rule ID:**
- **Rule name:**
- **Category:**
- **Severity:**
- **CWE mapping:**
- **OWASP mapping:**
- **Supported languages:**

**Vulnerable code example:**

```javascript
// Add a vulnerable example when applicable.
```

**Expected secure code example:**

```javascript
// Add a secure alternative when applicable.
```

**Detection limitations:**

<!-- Describe known false-positive and false-negative scenarios. -->

If no security rule changes apply, write N/A.

## 7. Testing

Describe the tests performed.

- [ ] Unit tests added or updated.
- [ ] Integration tests performed.
- [ ] Regression tests performed.
- [ ] Positive detection cases tested.
- [ ] Negative detection cases tested.
- [ ] Existing functionality verified.
- [ ] Cross-platform behaviour checked where relevant.
- [ ] `npm test` passes.
- [ ] `npm run scan:self` passes.
- [ ] `npm run pack:check` passes.

**Test commands and results:**

```bash
# Add commands and relevant results.
```

## 8. Documentation

- [ ] README updated where necessary.
- [ ] CHANGELOG updated where necessary.
- [ ] CLI documentation updated where necessary.
- [ ] Configuration documentation updated where necessary.
- [ ] Security rule documentation updated where necessary.
- [ ] No documentation changes required.

## 9. Compatibility and Performance

- [ ] Compatible with the supported Node.js runtime.
- [ ] No unintended breaking changes.
- [ ] No unnecessary runtime dependencies introduced.
- [ ] Performance impact considered.
- [ ] Existing CLI and API behaviour preserved where applicable.

**Known limitations or compatibility concerns:**

<!-- Explain any relevant concerns. -->

## 10. Screenshots or Sample Output

Attach screenshots, terminal output, or report examples when relevant.

<!-- Remove this section if not applicable. -->

## 11. Final Checklist

- [ ] My changes follow the project's contribution guidelines.
- [ ] I have reviewed my code before submitting.
- [ ] I have added appropriate tests.
- [ ] I have not included real credentials or sensitive information.
- [ ] My changes do not introduce known security regressions.
- [ ] I have provided sufficient information for review.

## 12. Additional Notes

Include any additional information maintainers should know.

---

**Thank you for helping improve Sinkhound!**

Built for developers. Designed for security.

**Sinkhound — Find the weakness before attackers do.**
