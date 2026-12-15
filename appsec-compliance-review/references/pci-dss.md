# PCI DSS v4.0.1 — software-relevant requirements

PCI DSS v4.0.1 (June 2024) is the only active version; all formerly future-dated requirements have been mandatory since 31 March 2025. Requirement numbers below are paraphrased summaries for code review. Confirm exact wording in the official standard before citing in an audit deliverable.

Many requirements are about operations (firewalls, physical security, HR). Mark those "Not verifiable from code" and list them for the auditor unless the repo contains the IaC/config for them.

## Req 3 — Protect stored account data

| ID | Check in code/config |
|---|---|
| 3.2.1 | Data retention: account data kept only as long as needed; there's a purge job or TTL. Look for tables/collections with PAN and no deletion logic. |
| 3.3.1 / 3.3.1.1–3.3.1.3 | SAD (full track, CVV/CVC, PIN/PIN block) not retained after authorisation — not in DB, files, logs, queues, caches, crash dumps, even encrypted. Search for fields named `track`, `cvv`, `cvc`, `cvv2`, `pinBlock`, `emvTag57`, `5A`/`57`/`9F1F` tag dumps. |
| 3.3.2 | SAD stored electronically before authorisation is encrypted with strong cryptography. |
| 3.4.1 | PAN masked when displayed: at most BIN (first 6 or 8) and last 4, only for roles with a business need. Check UI, receipts, admin panels, API responses, support tools. |
| 3.4.2 | Technical controls prevent copy/relocation of PAN via remote access unless authorised. |
| 3.5.1 | PAN unreadable wherever stored: keyed cryptographic hash of the whole PAN (3.5.1.1 — plain unkeyed hashes are not acceptable), truncation, tokenisation, or strong encryption with key management. Hashed and truncated versions of the same PAN must not be correlatable. |
| 3.5.1.2 | Disk/partition-level encryption alone is not sufficient for non-removable media; need file/column/field-level protection. |
| 3.6.1, 3.7.x | Key management: keys protected (stored in fewest locations, in SCD/HSM or encrypted with a KEK of equal or greater strength), key custodians, generation, distribution, storage, cryptoperiod rotation, retirement, split knowledge/dual control for manual clear-text key operations, prevention of unauthorised key substitution. Look for keys in code, config files, env vars committed to repo, Docker images. |

## Req 4 — Protect cardholder data in transit over open networks

| ID | Check |
|---|---|
| 4.2.1 | Strong cryptography for PAN over public networks: TLS 1.2+ with strong cipher suites; certificates validated; no fallback to plaintext. Flag disabled cert validation, `TLSv1`/`TLSv1.1`/`SSLv3`, weak ciphers, `http://` endpoints carrying PAN. |
| 4.2.1.1 | Inventory of trusted keys and certificates (pinning configs help, but inventory is procedural). |
| 4.2.2 | PAN never sent via end-user messaging (email, SMS, chat) unprotected. Check notification/email templates. |

## Req 6 — Develop and maintain secure systems and software

| ID | Check |
|---|---|
| 6.2.1–6.2.2 | Secure development process and annual developer training (procedural; check for SECURITY.md, secure coding guidelines). |
| 6.2.3 / 6.2.3.1 | Code review before release for bespoke code; look for CODEOWNERS, branch protection, required reviews. |
| 6.2.4 | Software engineering techniques prevent common attacks: injection, attacks on data structures, crypto misuse, business-logic abuse, access-control bypass, XSS/CSRF etc. Map OWASP Top 10 findings here. |
| 6.3.1 | Vulnerabilities identified and ranked (dependency scanning in CI). |
| 6.3.2 | Inventory of bespoke and third-party software components (SBOM). |
| 6.3.3 | Critical/high patches installed within one month of release. Flag outdated vulnerable dependencies. |
| 6.4.1 / 6.4.2 | Public-facing web apps protected (automated technical solution such as WAF that detects and blocks attacks, per 6.4.2). |
| 6.4.3 | Payment page scripts: inventory, authorisation and integrity check (SRI, CSP, script allowlist) for every script on pages where card data is entered. |
| 6.5.3–6.5.6 | Pre-prod separated from prod; separation of duties; live PANs not used in test (6.5.5); test data and accounts removed before prod (6.5.6). Search test fixtures for real-looking (Luhn-valid, non-test-BIN) PANs. |

## Req 7 & 8 — Access control and authentication

| ID | Check |
|---|---|
| 7.2.x | Least privilege, role-based access, deny by default in application authorisation. Application and system accounts with least privilege (7.2.5). |
| 8.2.x | Unique IDs; no shared/generic accounts. |
| 8.3.1–8.3.9 | Strong authentication: passwords ≥12 chars (8.3.6), lockout after ≤10 attempts for ≥30 min (8.3.4), passwords hashed with strong one-way crypto (8.3.2), password change rules for single-factor customer accounts (8.3.9). |
| 8.4.x / 8.5.1 | MFA for all access into the CDE and all non-console admin access; MFA not replayable or bypassable. |
| 8.6.1–8.6.3 | System/application accounts: no interactive login unless needed; passwords/secrets not hardcoded in scripts, config or source (8.6.2); periodic change based on risk analysis. Strong finding source for hardcoded credentials. |

## Req 10 — Logging and monitoring

| ID | Check |
|---|---|
| 10.2.1.x | Audit logs capture: user access to cardholder data, admin actions, access to audit logs, invalid access attempts, auth events, creation/deletion of system objects. |
| 10.2.2 | Each log entry has user ID, event type, date/time, success/failure, origin, affected resource. |
| 10.3.x | Logs protected from modification; no sensitive data written to logs. |
| 10.4.1.1 | Automated mechanisms for log review. |
| 10.6.x | Time synchronisation. |
| 10.7.x | Failures of critical security controls detected and alerted. |

## Req 11 & 12 (software-adjacent)

- 11.3 / 11.4: vulnerability scans and penetration tests (procedural; note if pentest scope includes this app).
- 11.6.1: change- and tamper-detection on payment pages (HTTP headers and script content as received by the browser).
- 12.3.1: targeted risk analysis for requirements with flexible frequency.
- 12.3.3: cryptographic cipher suites and protocols in use are documented and reviewed annually. A code review can produce the inventory as a by-product.
- 12.5.2: scope documented, including all data flows. Your data-flow map is a useful input.

## Typical high-value findings
1. PAN or SAD in logs, crash reports, analytics, or exception messages.
2. Unkeyed SHA-256 of PAN used as a "secure" lookup key (fails 3.5.1.1; PAN space is small enough to brute force).
3. Encryption keys in source, `application.yml`, `.env`, Android resources or Docker images.
4. CVV kept in a "pending transactions" table or a retry queue.
5. Real card numbers in unit-test fixtures or seed data.
6. TLS validation disabled "temporarily" for a processor sandbox and shipped to production.
7. Third-party scripts on checkout pages loaded without integrity controls.
