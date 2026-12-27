# Security Rules & Suppressions

Sinkhound ships with **81 built-in security rules** mapped to **CWE** and **OWASP Top 10 (2021)** across:

- **Secrets** (`SEC-*`) — API keys, private keys, database URIs with embedded credentials, hardcoded secrets (entropy-verified & masked).
- **Injection** (`INJ-*`) — SQLi, NoSQLi, OS command injection, `eval()`, `Function`, XSS (`innerHTML`, `dangerouslySetInnerHTML`, `v-html`), SSTI, ReDoS, `node:vm`.
- **Web Security** (`WEB-*`) — SSRF, open redirect, prototype pollution, permissive CORS, insecure cookies, JWT bypasses, mass assignment, CSRF disabled, `postMessage("*")`.
- **Cryptography** (`CRY-*`) — MD5/SHA-1, weak ciphers (DES/RC4/ECB), `createCipher`, disabled TLS verification, `Math.random`, static IVs, legacy SSL/TLS.
- **Filesystem** (`FS-*`) — Path traversal, permissive `chmod`, predictable `/tmp` paths, Zip Slip.
- **Supply Chain, Deserialization & IaC** (`SUP-*`) — `pickle`, `yaml.load`, `unserialize`, XXE, `curl | bash`, Docker `:latest` / `USER root`, privileged Kubernetes manifests, Terraform `0.0.0.0/0`, GitHub Actions script injection (`SUP-011`), **unpinned GitHub Actions (`SUP-012`)**, **`permissions: write-all` (`SUP-013`)**, and **suspicious `package.json` lifecycle scripts (`SUP-014`)**.
- **Language-Specific** (`PY-*`, `PHP-*`, and others).

Run `sinkhound rules` to list every rule, or `sinkhound explain <RULE_ID>` for remediation and examples.

## Inline Suppression Governance

Suppress a reviewed finding on the same line or the next line, optionally documenting a **reason** and an **expiration date**:

```js
// sinkhound-ignore-next-line INJ-005 --reason "static internal expression" --expires 2027-06-01
eval('1 + 1');
```

- **Active suppressions** are recorded in `stats.suppressedDetails` and displayed in HTML and Markdown suppression audit sections.
- **Expired suppressions** (`expires < today`) are automatically **re-surfaced as active findings** with `expiredSuppression: true` and counted in `stats.expiredSuppressions`.

## Baselines

Use baselines when introducing Sinkhound into a legacy repository:

```bash
# Create baseline
npx sinkhound . --write-baseline .sinkhound-baseline.json

# Scan ignoring baseline entries
npx sinkhound . --baseline .sinkhound-baseline.json --fail-on high
```
