# security_audit_owasp_pci

An agent skill for reviewing application code, configuration and architecture against security and data-protection standards, and producing an evidence-based gap report.

**Standards covered:** OWASP Top 10:2025, OWASP ASVS 5.0, OWASP API Security Top 10, OWASP MASVS 2.1 / Mobile Top 10, PCI DSS v4.0.1, PCI PIN (v3.1), PCI PTS POI, P2PE, MPoC, PCI Secure Software, GDPR (RODO) with Polish specifics, ePrivacy, EU Cyber Resilience Act, DORA, NIS2.

> This is a code-review aid, not a certification. PCI assessments need a QSA/QPA or recognised lab; GDPR conclusions belong to the controller's DPO/counsel. Requirements in `references/` are paraphrased; check the official documents before citing them in an audit.

## Layout

```
appsec-compliance-review/
├── SKILL.md                      # workflow: scope → recon → review → rate → report
├── references/
│   ├── applicability.md          # which standards apply to which app/data
│   ├── owasp-web-api.md          # Top 10:2025, ASVS 5.0, API Top 10
│   ├── owasp-mobile.md           # MASVS 2.1, Mobile Top 10, Android POS notes
│   ├── pci-dss.md                # PCI DSS v4.0.1 software-relevant requirements
│   ├── pci-pin-p2pe.md           # PCI PIN, PTS POI, P2PE, MPoC, Secure Software
│   ├── privacy-gdpr.md           # GDPR/RODO, UODO, ePrivacy, CRA, DORA, NIS2
│   └── report-template.md        # report structure and severity guide
└── scripts/
    └── scan_sensitive.py         # first-pass scanner (stdlib only)
```

## Installing the skill

- **Claude Code:** copy `appsec-compliance-review/` into `~/.claude/skills/` (personal) or `<project>/.claude/skills/` (per project).
- **Claude app:** zip the `appsec-compliance-review/` folder and upload it where you manage skills, if your plan/organisation allows custom skills.

Then ask for something like "review this repo against PCI DSS and OWASP" or "check this Android payment app for GDPR and PIN-handling issues".

## Using the scanner on its own

```bash
python3 appsec-compliance-review/scripts/scan_sensitive.py <path-to-repo> --format md > scan.md
python3 appsec-compliance-review/scripts/scan_sensitive.py <path-to-repo> --format json
```

It flags likely PANs (Luhn-checked), track data, PESEL, hardcoded secrets and keys, weak crypto, TLS bypasses, risky Android manifest settings, sensitive values in logs, SQL string building, unsafe C calls and more. Each hit is mapped to the relevant standards. Sensitive values are masked in the output, so the report never contains a full card number or key.

Every hit is a lead to verify, not a confirmed finding.

### In CI

```bash
python3 appsec-compliance-review/scripts/scan_sensitive.py . --min-severity high --fail-on critical
```

Exits with code 1 if any hit at or above the `--fail-on` severity is found.
