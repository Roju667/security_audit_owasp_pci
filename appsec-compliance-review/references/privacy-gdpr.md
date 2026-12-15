# Personal data: GDPR (RODO), Polish law, ePrivacy, CRA, DORA, NIS2

Paraphrased for engineering review. Not legal advice; legal conclusions belong to the controller's DPO/counsel. Your job is to find technical evidence for or against the GDPR principles and point out where documentation is needed.

## Data inventory (do this first)
Build a table of personal data the code touches: field, category (identifier, contact, financial, location, device ID, special category, national ID e.g. PESEL, children's data), source, purpose (if inferable), storage location, retention, recipients (third-party SDKs/APIs), transfer outside EEA. This table is also input to the Art. 30 record of processing and any DPIA.

## GDPR checks that code can evidence

| Article | Check |
|---|---|
| Art. 5(1)(c) data minimisation | Fields collected but never used; full objects stored where an ID would do; excessive permissions on mobile; analytics capturing free-text fields. |
| Art. 5(1)(e) storage limitation | Retention/deletion jobs exist for each personal-data store, including backups, logs, search indexes, data lakes, caches. |
| Art. 5(1)(f), Art. 32 security | Encryption in transit and at rest, pseudonymisation where possible, access control, logging of access, restore ability, regular testing. Reuse OWASP/PCI findings here. |
| Art. 6 lawful basis / Art. 7 consent | If consent is the basis: consent captured, versioned, timestamped, withdrawable as easily as given; processing actually gated on it. |
| Art. 9 special categories | Health, biometrics used for identification, etc.: explicit legal condition, stronger protection, DPIA likely. Biometric templates should stay on device (e.g. platform biometrics), not be uploaded. |
| Art. 12–22 data subject rights | Implementations or admin tooling for access/export (Art. 15, 20 in machine-readable format), rectification (16), erasure (17) that really propagates to all stores and processors, restriction (18), objection (21), and no solely-automated decisions with significant effects without safeguards (22). |
| Art. 25 privacy by design/default | Default settings are the most privacy-protective; optional data and tracking off by default; pseudonymous identifiers internally. |
| Art. 28 processors | Every third-party SDK/API receiving personal data is a processor or a separate controller; list them for the DPA check. |
| Art. 30 records | Provide your data inventory as input. |
| Art. 33–34 breach notification | Detection and alerting exist so a breach can be reported to the supervisory authority within 72 hours; logs adequate to scope a breach. |
| Art. 35 DPIA | Likely required for large-scale special categories, systematic monitoring, new tech, profiling, combining datasets; flag when you see these. |
| Art. 44–49 transfers | Data sent to non-EEA services (US analytics, LLM APIs, crash reporting, cloud regions): note the region and that a transfer mechanism (adequacy incl. EU-US DPF, SCCs) is needed. |

## Poland-specific notes
- Supervisory authority: Prezes UODO (uodo.gov.pl).
- National act: Ustawa z dnia 10 maja 2018 r. o ochronie danych osobowych, plus sectoral rules (e.g. Labour Code limits on employee data and monitoring, banking law secrecy, health records).
- PESEL is a national identifier: avoid using it as a general user ID or lookup key, don't display it in full, don't log it, collect only when a legal provision requires it. Validate with its checksum when it is collected.
- Cookies and device storage/access: Prawo komunikacji elektronicznej (in force since 10 Nov 2024) implements the ePrivacy rule. Non-essential cookies, SDK identifiers and similar need prior consent. Check that analytics/ads SDKs don't initialise before consent.

## ePrivacy (all EU)
- Applies to storing or reading information on the user's terminal equipment (cookies, localStorage, mobile identifiers, fingerprinting), regardless of whether it's personal data.
- Only strictly necessary storage is exempt from consent.
- Check: consent management platform present; tags/SDKs blocked until consent; rejecting is as easy as accepting; no fingerprinting as a workaround.

## EU Cyber Resilience Act (products with digital elements)
- Reporting of actively exploited vulnerabilities and severe incidents applies from 11 Sep 2026; most other obligations from 11 Dec 2027.
- Code-review-relevant expectations: no known exploitable vulnerabilities at release, secure-by-default configuration, security updates delivered separately from feature updates where feasible, SBOM, protection of confidentiality/integrity, data minimisation, attack-surface reduction, logging, a coordinated vulnerability disclosure policy (look for SECURITY.md / security.txt).
- Payment terminals and other products already covered by sector regulations may be treated differently; flag for the product's compliance owner.

## DORA (EU financial entities, since 17 Jan 2025)
- ICT risk management, incident classification and reporting, resilience testing (including TLPT for significant entities), ICT third-party risk register.
- From code: dependency/third-party inventory, logging and alerting supporting incident classification, backup/restore tests, documented recovery objectives.

## NIS2
- Applies to essential/important entities via national transposition; requires risk management measures including secure development, vulnerability handling, supply-chain security, crypto policy, MFA. Map existing OWASP/PCI findings to these areas rather than duplicating them.

## Typical privacy findings in code
1. Personal data (emails, phone numbers, PESEL, addresses) in logs and crash reports.
2. Analytics events carrying user-entered free text or identifiers.
3. "Delete account" that only flags a row as inactive while data stays in search indexes, backups, and third-party tools with no documented retention.
4. Third-party SDKs initialised in `Application.onCreate()` before consent.
5. Production database dumps used in dev/test without anonymisation.
6. Personal data sent to non-EEA LLM/AI APIs without the transfer and processor checks.
