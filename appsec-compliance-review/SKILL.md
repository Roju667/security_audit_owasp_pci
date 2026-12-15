---
name: appsec-compliance-review
description: Review an application's source code, configuration and architecture against OWASP Top 10:2025, OWASP ASVS/MASVS, PCI DSS v4.0.1, PCI PIN, PCI P2PE/PTS/MPoC and personal-data rules (GDPR, Polish UODO, ePrivacy, EU CRA), and produce an evidence-based gap report with findings mapped to control IDs. Use this whenever the user asks for a security review, compliance check, audit prep, gap analysis, "is this PCI compliant", "check against OWASP", GDPR/RODO review, PIN or key-handling review, payment terminal / SoftPOS / payment app review, or a pre-pentest code check, even if they name only one standard or just say "review this for security".
---

# AppSec & Compliance Review

Review an application (repository, module, diff, architecture doc or APK/firmware sources) against the security and data-protection standards that actually apply to it, and produce a report a developer can act on and an assessor can trace.

A code review can find evidence of technical gaps. It cannot certify compliance: PCI DSS needs a QSA or SAQ, PCI PIN a QPA, P2PE/PTS/MPoC a recognised lab, GDPR accountability rests with the controller. Say this once in the report, and keep a separate list of controls that need organisational or runtime evidence instead of pretending code alone answers them.

## Workflow

### 1. Scope and applicability (always first)

Read `references/applicability.md` and decide which standards apply. Establish:

- **What it is**: web app, REST/GraphQL API, Android/iOS app, payment terminal app (Telium/Tetra, Android POS), SoftPOS/MPoC, backend/HSM integration, library/SDK, firmware.
- **What data it touches**: PAN, sensitive authentication data (track, CVV, PIN, PIN block), cryptographic keys, personal data, special-category data (health, biometrics), national IDs (e.g. PESEL), credentials.
- **Where data flows**: entry points, storage, logs, third parties, cross-border transfers.

If the user did not say and the code does not make it obvious, ask one short question (e.g. "Does this app ever see PAN or PIN data in clear, or only tokens?"). If nobody is there to answer, assume the stricter case, state the assumption at the top of the report, and continue.

### 2. Reconnaissance

- Map the stack (languages, frameworks, build files, manifests, IaC, Dockerfiles, CI).
- List entry points (routes, controllers, exported Android components, intent filters, deep links, IPC, serial/USB/NFC handlers, message queues).
- Run the bundled scanner for a fast first pass:

  ```bash
  python3 <skill-dir>/scripts/scan_sensitive.py <repo-path> --format md > scan.md
  ```

  It flags likely PANs (Luhn-checked), track data, PESEL, hardcoded secrets/keys, weak crypto, TLS bypasses, risky Android manifest flags, sensitive data in logs, SQL concatenation and unsafe C calls. Matches are masked in the output so the report itself never leaks card data. Treat every hit as a lead to verify by reading the code, not as a finding.
- If these tools are already installed, use them too and fold their results in (do not install anything without asking): `semgrep`, `gitleaks`/`trufflehog`, `osv-scanner`, `trivy`, `npm audit`, `pip-audit`, Gradle `dependencyCheck`, `mobsf`, `cppcheck`, `flawfinder`.

### 3. Review against each applicable standard

Load only the reference files that apply:

| Standard | Reference file | Load when |
|---|---|---|
| OWASP Top 10:2025, ASVS 5.0, API Top 10 | `references/owasp-web-api.md` | any app with a server, web UI or API |
| OWASP MASVS 2.1 / Mobile Top 10 | `references/owasp-mobile.md` | Android/iOS app, Android POS, SoftPOS |
| PCI DSS v4.0.1 | `references/pci-dss.md` | app stores, processes or transmits cardholder data, or can affect CDE security |
| PCI PIN, PTS POI, P2PE, MPoC, Secure Software | `references/pci-pin-p2pe.md` | PIN entry/translation, key management, terminals, HSMs, P2PE, SoftPOS |
| GDPR / RODO, ePrivacy, CRA, DORA, NIS2 | `references/privacy-gdpr.md` | any personal data, or product sold in the EU |

Work through the checklist in each file. Trace sensitive data end to end, because most real compliance failures are a value leaking somewhere unexpected (a log line, a crash report, an analytics event, a cache, a backup, a debug endpoint) rather than a missing algorithm. Read the actual code paths; don't conclude from file names.

One issue often violates several standards (e.g. PAN in logcat → PCI DSS 3.4/10.3, MASVS-STORAGE-2, GDPR Art. 32, OWASP A09). Record it once with all mappings.

### 4. Rate each finding

- **Severity**: Critical / High / Medium / Low / Info. Base it on exploitability and impact on the data in scope: any clear-text PIN, key or SAD exposure is Critical; PAN exposure High or Critical.
- **Confidence**: Confirmed (read the code path) / Likely / Needs verification (depends on runtime config or deployment).
- **Evidence**: `path/to/file.kt:123` plus a short snippet with secrets masked.
- **Fix**: concrete, in the project's language and frameworks.

Never paste a full PAN, key, key component, PIN block or password into the report; mask it (first 6 / last 4 for PAN, `****` for secrets).

### 5. Report

Use `references/report-template.md`. Put it in a file (Markdown by default, or the format the user asked for). Order findings by severity. End with:
- a control-coverage matrix per standard (Pass / Gap / Not verifiable from code / N/A),
- the list of organisational/runtime evidence an auditor will ask for,
- prioritized remediation steps.

## Principles

- **Evidence over checklists.** A control is "Pass" only if you saw the code or config that implements it. Otherwise it is "Not verifiable from code".
- **Versions matter.** Cite the version you checked against (e.g. "PCI DSS v4.0.1 Req. 3.5.1.1"). Standards change; if web access is available and the user needs audit-grade accuracy, confirm the current version and requirement numbering on the official site (pcisecuritystandards.org, owasp.org, eur-lex.europa.eu, uodo.gov.pl) before finalising. The reference files paraphrase requirements; they do not replace the official text.
- **Scope honestly.** Say what you did not review (other repos, infrastructure, HSM config, the build pipeline you could not see).
- **Prefer reducing scope to adding controls.** Tokenisation, P2PE, hosted payment fields or not storing data at all often remove whole requirement sets; recommend them when they fit.
- **Be precise with language-specific advice.** Kotlin/Java, C/C++, TypeScript, Python, Go, Swift have different failure modes; tailor fixes to the stack you saw.
