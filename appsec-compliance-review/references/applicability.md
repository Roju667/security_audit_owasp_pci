# Applicability: which standards apply

Decide this before reviewing anything. Over-scoping wastes time; under-scoping misses the requirements that matter most.

## Decision table

| Question | If yes → apply |
|---|---|
| Does the app have a server side, web UI or exposes/consumes an API? | OWASP Top 10:2025 + ASVS 5.0 (level 1 baseline, level 2 for anything handling payments or personal data, level 3 for high-assurance) + OWASP API Security Top 10 (2023) for APIs |
| Is it a mobile app (Android/iOS), Android-based POS, or SoftPOS? | OWASP MASVS 2.1 + Mobile Top 10 (2024); MASVS-RESILIENCE only if it handles high-value data (payments, keys, identity) |
| Does it store, process or transmit PAN, or can it affect the security of systems that do? | PCI DSS v4.0.1 (software-relevant requirements) |
| Does it capture, encrypt, translate or verify PINs, or manage PIN/data-encryption keys? | PCI PIN Security Requirements (v3.1 at last check) |
| Is it terminal (POI) firmware or an app running on a PCI PTS-approved device? | PCI PTS POI (v7.0 is the newest major version; device approvals reference specific versions) + vendor security guidance (e.g. Ingenico/Worldline, Verifone, PAX app-signing and security rules) |
| Is it part of a P2PE solution (encryption at the POI, decryption at a secure environment)? | PCI P2PE (domains: device management, application security, decryption environment, key management) |
| Is it a COTS-device payment acceptance app (SoftPOS, PIN on glass)? | PCI MPoC (successor to SPoC/CPoC) |
| Is it payment software sold to third parties? | PCI Secure Software Standard + Secure SLC (replaced PA-DSS) |
| Does it process personal data of people in the EU, or is the controller in the EU? | GDPR; plus national law (in Poland: Ustawa o ochronie danych osobowych 2018, sectoral rules, UODO guidance) |
| Does it store/read information on the user's device (cookies, SDK identifiers, analytics) in the EU? | ePrivacy rules as transposed nationally (Poland: Prawo komunikacji elektronicznej, in force since Nov 2024) |
| Is it a product with digital elements placed on the EU market? | EU Cyber Resilience Act (vulnerability/incident reporting obligations apply from 11 Sep 2026; most other obligations from 11 Dec 2027) |
| Is the operator an EU financial entity (bank, payment institution, e-money)? | DORA (applies since 17 Jan 2025): ICT risk, incident reporting, third-party risk, testing |
| Is the operator an essential/important entity (energy, banking, health, digital infrastructure…)? | NIS2 as transposed nationally (check current Polish KSC status) |

## Scoping notes for payments

- **Sensitive authentication data (SAD)** = full track data, CVV/CVC, PIN and PIN block. It must not be stored after authorisation, even encrypted (issuers have narrow exceptions). Any persistence of SAD is a top-severity finding.
- **PAN alone** puts the system in PCI DSS scope. Tokens from a provider generally don't, unless the app can de-tokenise.
- **Clear-text PIN** may exist only inside a secure cryptographic device (PTS-approved PED, HSM, or MPoC-certified secure environment). Any code path where an application process sees a clear PIN on a general-purpose OS is Critical unless that architecture is formally certified (MPoC).
- **P2PE** reduces merchant scope dramatically but only if the encryption happens in the SCD and the merchant environment never sees clear data or keys.
- A mobile app using a hosted payment SDK (card fields rendered by the PSP) usually keeps PAN out of the app; verify that the app doesn't read those fields, screenshot them, or log SDK callbacks.

## Scoping notes for personal data

- Personal data includes device IDs, IP addresses, advertising IDs, location, and pseudonymised data. Only truly anonymised data is out of scope.
- Special categories (GDPR Art. 9: health, biometrics for identification, religion, etc.) raise the bar and usually require a DPIA.
- National ID numbers (PESEL in Poland) have extra national conditions (GDPR Art. 87); treat them like high-risk identifiers.
- Payment data is also personal data: PCI and GDPR apply simultaneously.
