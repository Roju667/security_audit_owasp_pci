# OWASP Top 10:2025, ASVS 5.0, API Security Top 10 (2023)

The Top 10 is an awareness list of risk categories, not a testable standard. Use it to organise findings; use ASVS 5.0 (released May 2025) when you need verifiable requirement IDs. Cite ASVS requirements as `v5.0.0-<chapter>.<section>.<req>` when you can identify them; if unsure of the exact ID, cite the chapter only.

## Top 10:2025 categories and what to look for in code

### A01 Broken Access Control (now includes SSRF)
- Every endpoint enforces authorisation server-side; no reliance on hidden UI, client checks or obscure URLs.
- Object-level checks: does `GET /orders/{id}` verify the order belongs to the caller (IDOR/BOLA)?
- Function-level checks on admin/ops endpoints; deny-by-default middleware.
- CORS: no `*` with credentials; no reflecting arbitrary `Origin`.
- JWT/session: server validates signature, `alg`, audience, expiry; no `none`; claims not trusted for roles unless signed.
- Path traversal on file download/upload (`../`, absolute paths, zip slip).
- SSRF: user-controlled URLs fetched server-side (webhooks, image fetchers, PDF renderers) → allowlist, block internal ranges and cloud metadata (169.254.169.254), disable redirects.
- Multi-tenant isolation: tenant ID derived from the session, never from the request body.

### A02 Security Misconfiguration
- Debug modes, stack traces, actuator/admin endpoints, Swagger UIs exposed in production.
- Default credentials, sample apps, verbose error pages.
- Security headers: HSTS, CSP, X-Content-Type-Options, frame-ancestors, Referrer-Policy.
- Cookie flags: `Secure`, `HttpOnly`, `SameSite`.
- Cloud/IaC: public buckets, open security groups, overly broad IAM, unencrypted storage.
- XML parsers with external entities enabled (XXE now lives here).
- Containers running as root, secrets baked into images.

### A03 Software Supply Chain Failures (new; extends "vulnerable components")
- Dependency inventory / SBOM exists (also PCI DSS 6.3.2).
- Known-vulnerable versions (run osv-scanner/trivy/npm audit if available).
- Lockfiles committed; versions pinned; no `latest` or wildcard ranges for production.
- Dependencies from trusted registries only; no install-time scripts from unknown packages; dependency confusion (internal package names resolvable publicly).
- CI/CD: secrets scoped, pipeline files protected, third-party GitHub Actions pinned by SHA, build provenance/signing.
- Unmaintained or abandoned libraries in security-relevant roles.

### A04 Cryptographic Failures
- Sensitive data classified; encrypted in transit (TLS 1.2+, prefer 1.3) and at rest where required.
- No MD5/SHA-1 for security, no DES/3DES for new designs, no RC4, no ECB mode, no static IVs/nonces, no home-made crypto.
- Passwords hashed with Argon2id, scrypt, bcrypt or PBKDF2 with high work factor and per-user salt.
- Cryptographically secure randomness (`SecureRandom`, `secrets`, `crypto.randomBytes`), never `Random`/`Math.random` for tokens, OTPs, IDs used as secrets.
- Keys not hardcoded; stored in KMS/HSM/Keystore/vault; rotation possible.
- Certificate validation not disabled anywhere (custom TrustManagers, `verify=False`, `rejectUnauthorized: false`).

### A05 Injection (includes XSS)
- SQL/NoSQL: parameterised queries/ORM bindings, no string concatenation or template interpolation into queries.
- OS command execution with user input; LDAP, XPath, expression-language and template injection (SSTI).
- XSS: framework auto-escaping not bypassed (`dangerouslySetInnerHTML`, `v-html`, `|safe`, `innerHTML`); CSP as defence in depth.
- Log injection (CRLF), header injection.
- LLM features: prompt injection, untrusted model output passed to tools, SQL or HTML.

### A06 Insecure Design
- Threat model exists for payment and personal-data flows.
- Business-logic abuse: negative amounts, replayed requests, race conditions on balances/refunds, coupon stacking, missing idempotency keys.
- Rate limits and anti-automation on login, OTP, card-testing-prone endpoints (card-testing attacks against payment endpoints).
- Secure defaults; least data collected.

### A07 Authentication Failures
- MFA available/enforced for admin and sensitive actions (PCI DSS 8.4 for CDE access).
- Brute-force protection, credential-stuffing defences, no user enumeration through messages or timing.
- Password policy (min 12 chars for PCI scope, check against breached-password lists).
- Session IDs rotated on login, invalidated on logout and password change, reasonable idle/absolute timeouts.
- Secure password reset (single-use, short-lived, not guessable tokens).
- OAuth/OIDC: PKCE for public clients, state/nonce validated, exact redirect URI matching.

### A08 Software or Data Integrity Failures
- Unsafe deserialisation (Java `ObjectInputStream`, Python `pickle`, .NET `BinaryFormatter`, YAML `load`).
- Update mechanisms verify signatures (apps, firmware, plugins, terminal parameter files).
- Integrity of client-side scripts on payment pages: SRI, script inventory (PCI DSS 6.4.3), tamper detection (11.6.1).
- Webhooks verified (HMAC signature, timestamp, replay protection).

### A09 Security Logging and Alerting Failures
- Security events logged: logins, failures, access-control denials, admin actions, key operations, data exports.
- Logs never contain secrets, PAN (unmasked), SAD, passwords, session tokens, full personal data beyond need.
- Logs protected against tampering and shipped centrally; alerts defined for suspicious patterns.
- Timestamps synchronised (PCI DSS 10.6).

### A10 Mishandling of Exceptional Conditions (new)
- Fail closed: an exception in an auth/authorisation/crypto check must deny, not allow.
- No swallowed exceptions around security decisions (`catch (e) {}` returning true/default).
- Errors don't leak internals to clients (stack traces, SQL errors, file paths).
- Resource exhaustion handled (timeouts, limits on upload size, pagination, regex DoS).
- Partial failures in multi-step transactions leave consistent state (no charge without order, no refund twice).
- Null/unchecked return values in C (`malloc`, crypto API return codes) handled.

## OWASP API Security Top 10 (2023) quick map
API1 BOLA · API2 Broken Authentication · API3 Broken Object Property Level Authorization (mass assignment, excessive data exposure) · API4 Unrestricted Resource Consumption · API5 Broken Function Level Authorization · API6 Unrestricted Access to Sensitive Business Flows · API7 SSRF · API8 Security Misconfiguration · API9 Improper Inventory Management (old/undocumented API versions) · API10 Unsafe Consumption of APIs (trusting third-party responses).

Check in particular: DTOs that serialise entire entities (leaking fields), request binding directly into entities (mass assignment), and forgotten `/v1/` endpoints still deployed.
