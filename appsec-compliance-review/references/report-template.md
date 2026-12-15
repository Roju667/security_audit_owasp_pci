# Report template

Use this structure. Keep findings concise; developers read the fix, auditors read the mapping.

```markdown
# Security & Compliance Review — <application name>

**Date:** <YYYY-MM-DD> · **Revision reviewed:** <commit/tag/branch> · **Reviewer:** Claude (automated-assisted code review)

> This review assesses technical evidence in the provided code and configuration. It is not a PCI DSS ROC/SAQ, PCI PIN, P2PE, PTS or MPoC assessment, nor a legal opinion on GDPR compliance. Controls marked "Not verifiable from code" require organisational or runtime evidence.

## 1. Scope
- Components reviewed: …
- Out of scope / not available: …
- Application type: …
- Data in scope: PAN ☐ SAD ☐ PIN/PIN block ☐ Crypto keys ☐ Personal data ☐ Special-category data ☐ National IDs ☐
- Standards applied (with versions): OWASP Top 10:2025, ASVS 5.0.0 L<n>, MASVS 2.1.0, PCI DSS v4.0.1, PCI PIN v3.1, GDPR, …
- Assumptions: …

## 2. Executive summary
3–6 sentences: overall posture, number of findings per severity, the 1–3 issues that matter most, and whether any issue blocks release or audit.

| Severity | Count |
|---|---|
| Critical | |
| High | |
| Medium | |
| Low | |
| Info | |

## 3. Data-flow summary
Short description (or a Mermaid diagram) of where sensitive data enters, is processed, stored, logged and leaves.

## 4. Findings

### F-01 <Short title> — <Severity>
- **Confidence:** Confirmed / Likely / Needs verification
- **Location:** `path/file.ext:line` (+ others)
- **Standards:** OWASP A04:2025 · ASVS v5.0.0-<id> · PCI DSS 3.5.1.1 · MASVS-STORAGE-2 · GDPR Art. 32
- **Description:** what is wrong and why it matters, in 2–4 sentences.
- **Evidence:**
  ```<lang>
  <minimal snippet, secrets masked>
  ```
- **Recommendation:** concrete fix for this stack (code sample if short).
- **References:** link to the official standard section if available.

(repeat per finding, ordered by severity)

## 5. Control coverage matrix
One table per applied standard.

| Control | Status | Notes / Finding IDs |
|---|---|---|
| PCI DSS 3.3.1 SAD not retained | Gap | F-02 |
| PCI DSS 8.4 MFA | Not verifiable from code | IdP config not in repo |
| … | Pass / Gap / Not verifiable / N/A | |

## 6. Evidence an assessor will ask for
Bullet list of procedural or runtime evidence not obtainable from code (key ceremony records, HSM configuration, pentest report, DPIA, Art. 30 record, DPA contracts, training records, WAF config, log retention settings…).

## 7. Remediation plan
| Priority | Finding(s) | Action | Effort (S/M/L) |
|---|---|---|---|
| 1 | F-01, F-03 | … | S |

## Appendix A — Automated scan summary
Scanner(s) used, versions, counts, and which hits were dismissed as false positives (with reason).

## Appendix B — Personal data inventory
| Field | Category | Purpose | Stored in | Retention | Shared with | Transfer outside EEA |
```

## Severity guide

| Severity | Examples |
|---|---|
| Critical | Clear PIN or PIN-encryption key outside an SCD; SAD persisted; keys hardcoded in shipped binaries; auth bypass; RCE; SQLi on a data store with PAN or personal data |
| High | PAN stored unprotected or with unkeyed hash; PAN/personal data in logs; TLS validation disabled; IDOR exposing other users' data; exported Android component leaking sensitive data |
| Medium | Missing security headers on sensitive pages; weak password policy; outdated dependency with exploitable but mitigated CVE; missing retention job |
| Low | Verbose errors without sensitive data; missing defence-in-depth controls |
| Info | Hardening suggestions, documentation gaps |
