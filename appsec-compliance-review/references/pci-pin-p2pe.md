# PCI PIN, PTS POI, P2PE, MPoC, Secure Software

PCI PIN Security Requirements v3.1 (2021) was the current version at the time of writing; PTS POI v7.0 is the newest device standard. Requirements are paraphrased. Verify current versions and key-block migration dates against pcisecuritystandards.org and card-brand bulletins before citing in an assessment.

Most of PCI PIN is about operations (key ceremonies, secure rooms, HSM management, device inventory). A code review addresses the software side: how the application handles PINs, PIN blocks and keys, and how it talks to the SCD/HSM. Mark procedural items "Not verifiable from code".

## PCI PIN control objectives (overview)

1. PINs are processed using equipment and methods that keep them secure.
2. Keys are generated so that no key is predictable.
3. Keys are conveyed or transmitted securely.
4. Key loading to HSMs and PIN entry devices is handled securely.
5. Keys are used in a way that prevents or detects unauthorised use.
6. Keys are administered securely (storage, backup, destruction, compromise handling).
7. Equipment used to process PINs and keys is managed securely (lifecycle, inventory, tamper).

## Code-level checklist

### PIN handling (CO 1)
- Clear-text PIN exists only inside an SCD (PTS-approved PED secure processor, HSM, or a certified MPoC secure environment). The application never receives, stores, logs, or passes a clear PIN through general-purpose memory.
- PIN entry uses the device's secure PIN entry API (e.g. vendor secure keypad/PIN prompt), not a regular UI text field or a custom keypad drawn by the app.
- PIN encrypted at the point of entry into an ISO 9564-1 PIN block. Acceptable online formats: 0, 3, 4 (format 4 for AES); format 1 only where the PAN is unavailable; format 2 is for offline ICC use only. Flag any other format or any custom block construction outside the SCD.
- PIN blocks never logged, persisted beyond the transaction, or included in debug dumps, EMV tag traces, crash reports or support bundles.
- PIN translation happens only inside an HSM (`translate PIN block` command); the host application never decrypts a PIN block itself.
- No PIN in clear text in host-to-HSM traffic; HSM command logs scrubbed.

### Key generation & randomness (CO 2)
- Keys generated inside an HSM/SCD or by a certified RNG, not by `rand()`, `Random`, `Math.random`, or time-seeded generators in application code.
- Test keys / known keys (all-zero, `0123456789ABCDEF`, vendor sample keys) not present in production builds or config.

### Key transport, loading, key blocks (CO 3–4)
- Keys exchanged encrypted under a KEK of equal or greater strength, using key blocks (ANSI X9.143 / TR-31, ISO 20038, or vendor-proprietary formats that bind key usage) rather than bare ECB-encrypted variants. Key-block migration deadlines have passed for host-to-host and are rolling out to devices; treat non-key-block key exchange as a finding and confirm the applicable phase date.
- Remote key loading uses asymmetric techniques (e.g. TR-34) with mutual authentication; device identity verified; no clear keys over the wire.
- Key components (for manual loading) never appear together in code, logs or a single file; dual control and split knowledge.
- Key check values (KCVs) are truncated (do not output a full encryption of zeros) and used only for verification.

### Key usage (CO 5)
- Key separation: PIN encryption keys, data encryption keys, MAC keys and KEKs are distinct and enforced by key-block attributes or HSM key types; a key is never used for more than one purpose.
- Unique key per device: DUKPT (TDES DUKPT, preferably AES DUKPT per X9.24-3) or Master/Session with unique terminal master keys. Flag a shared fixed key across a fleet.
- TDEA keys at least double-length; single DES prohibited. Prefer AES for new designs.
- No production keys in test/dev, no test keys in production; environments distinguishable by key hierarchy.
- MAC verification on host messages where used; replay protection.

### Key administration (CO 6)
- Keys stored only in SCD/HSM or encrypted under KEKs; never plaintext in files, DB, env vars, source, firmware images, Android assets/resources.
- Secure zeroisation in code that briefly handles key material: use `explicit_bzero`/`memset_s`/`SecureZeroMemory` (plain `memset` before `free` can be optimised away); in Java/Kotlin use `ByteArray` and `fill(0)`, never `String` for keys/PINs (strings are immutable and interned).
- Compromise procedures: ability to revoke and replace keys at fleet scale (look for remote key update functionality).

### Device / equipment (CO 7)
- Application signed per the vendor's code-signing scheme; no debug/unsigned builds in production; no developer/"test mode" bypass flags.
- Firmware/parameter updates authenticated and integrity-checked.
- Tamper events handled (keys erased by the device; the app doesn't try to recover or cache them).

## PTS POI — what matters to an application developer
- The device's PTS approval covers the device and firmware, not your application. The application must not weaken it: don't use undocumented APIs, don't disable secure PIN prompts, don't display messages on the PIN screen that solicit PIN entry outside the secure flow ("prompt control" rules — display prompts must be authenticated or controlled by the device).
- On Android-based POI: follow the vendor's separation between the Android "application processor" and the secure processor; never request raw card/PIN data APIs in production profiles.

## PCI P2PE (if part of a P2PE solution)
- Encryption of account data happens in the SCD at the point of capture; the merchant-facing application sees only ciphertext/tokens.
- Applications on the POI that could access clear-text account data must be assessed as P2PE applications; check whether the app is in that category.
- Decryption only in a secure decryption environment (HSM), with key management per P2PE key-management domain; decrypted data not persisted.
- No "fallback to clear" mode in code paths (e.g. when encryption fails, the app must decline, not send clear data). Check error handling carefully (this overlaps OWASP A10).

## PCI MPoC (SoftPOS / PIN on COTS)
- PIN entry on a commercial phone allowed only within an MPoC-certified solution: isolated PIN capture, attestation and monitoring back end, white-box/obfuscation of keys, runtime protections.
- The app must have attestation (device integrity, app integrity, debugger/root/hook detection) reported to a monitoring service that can disable the app.
- PIN and card data separated (PIN captured and encrypted separately from card read).
- Map to MASVS-RESILIENCE controls and document which are implemented by a third-party SDK.

## PCI Secure Software Standard (payment software for third parties)
- Covers sensitive asset identification, secure defaults, sensitive data retention, protection of sensitive data, authentication/access control, crypto, attack detection, threat and vulnerability management, software updates, vendor security guidance. Use it as the structure when the reviewed product is commercial payment software.
