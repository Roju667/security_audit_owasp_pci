# OWASP MASVS 2.1 and Mobile Top 10 (2024)

MASVS v2.1.0 (Jan 2024) has 24 controls in 8 groups. Cite as `MASVS-<GROUP>-<n>`. Test procedures are in the OWASP MASTG. Map findings to Mobile Top 10 2024 (M1–M10) for awareness reporting.

Mobile Top 10 2024: M1 Improper Credential Usage · M2 Inadequate Supply Chain Security · M3 Insecure Authentication/Authorization · M4 Insufficient Input/Output Validation · M5 Insecure Communication · M6 Inadequate Privacy Controls · M7 Insufficient Binary Protections · M8 Security Misconfiguration · M9 Insecure Data Storage · M10 Insufficient Cryptography.

## MASVS-STORAGE (sensitive data at rest)
- No sensitive data in `SharedPreferences`, plain files, SQLite, Room, or external storage unless encrypted with a Keystore-backed key (Jetpack `security-crypto` is deprecated; prefer Keystore + Tink or your own AES-GCM wrapper).
- `android:allowBackup` / `dataExtractionRules` exclude sensitive files; iOS files use appropriate Data Protection class and are excluded from backups when needed.
- No secrets, PAN, PIN, tokens or personal data in logcat/`NSLog`, crash reports (Crashlytics/Sentry breadcrumbs), analytics events, clipboard, notifications, screenshots/recents (use `FLAG_SECURE` on payment and PIN screens), keyboard caches (disable suggestions on sensitive fields), WebView caches.
- Release builds strip `Log.d/v/i` (R8 `-assumenosideeffects`) — but don't rely on it; never log sensitive values at any level.

## MASVS-CRYPTO
- Keys in Android Keystore / iOS Keychain + Secure Enclave, hardware-backed (StrongBox where available) for high-value keys; `setUserAuthenticationRequired` where appropriate.
- No hardcoded keys, IVs, or salts in code or resources (they are trivially extracted from APKs).
- AES-GCM or ChaCha20-Poly1305; no ECB, no CBC without MAC, no `Random` for crypto.
- `Cipher.getInstance("AES")` defaults to ECB on Android — flag it.

## MASVS-AUTH
- Authentication and authorisation enforced on the server, not only in the app.
- Biometric auth bound to a Keystore `CryptoObject` (not just a boolean callback from `BiometricPrompt`).
- Tokens short-lived, refresh tokens stored securely, revoked on logout.

## MASVS-NETWORK
- TLS everywhere; `usesCleartextTraffic="false"`, Network Security Config without `cleartextTrafficPermitted="true"` for production domains; iOS ATS not globally disabled.
- No custom `X509TrustManager` that accepts all, no `HostnameVerifier` returning true, no `onReceivedSslError` → `handler.proceed()`.
- Certificate pinning for payment/backend APIs where the risk justifies it, with a backup pin and rotation plan.

## MASVS-PLATFORM
- Exported components (`activity`, `service`, `receiver`, `provider`) only when needed, protected by signature-level permissions; Android 12+ requires explicit `android:exported`.
- Intents: no implicit intents carrying sensitive data; validate data from incoming intents and deep links (they're attacker-controlled); `PendingIntent` with `FLAG_IMMUTABLE`.
- `ContentProvider`: no path traversal via `openFile`, `grantUriPermissions` scoped.
- WebView: JavaScript disabled unless needed; `addJavascriptInterface` only with trusted content; `setAllowFileAccess(false)`, `setAllowUniversalAccessFromFileURLs(false)`; don't load untrusted URLs.
- Tapjacking/overlay protection on PIN/payment screens (`filterTouchesWhenObscured`, Android 12+ `setHideOverlayWindows`).

## MASVS-CODE
- Min SDK reasonable, target SDK current; dependencies up to date (M2).
- Input from network, IPC, files, QR/NFC validated; no dynamic code loading from writable locations; no `Runtime.exec` with external input.
- App enforces updates when a critical security fix ships.
- Native code (JNI/NDK): memory-safety review as for C/C++.

## MASVS-RESILIENCE (only for high-value apps: payments, SoftPOS, banking, keys)
- Root/jailbreak, debugger, emulator, hooking (Frida) detection, used as signals, not the sole control.
- Integrity: Play Integrity / App Attest verified server-side.
- Obfuscation (R8 full mode, string encryption for sensitive constants), anti-tampering.
- For SoftPOS these are mandatory parts of MPoC attestation and monitoring (see `pci-pin-p2pe.md`).

## MASVS-PRIVACY (added in 2.1)
- Data minimisation: request only needed permissions; no background location, contacts, SMS, etc. without clear need.
- Third-party SDKs inventoried with what data they collect (Google Play Data safety / Apple privacy manifest must match reality).
- Consent obtained before analytics/advertising SDKs initialise (ePrivacy; see `privacy-gdpr.md`).
- Advertising ID / device identifiers not combined with personal data without a basis; user can opt out and delete their data.

## Android POS terminals (Android-based PTS devices)
- Follow the vendor's security guide: app signing by the vendor's key hierarchy, restricted APIs for PIN entry and card readers, no access to secure processor except via the vendor SDK.
- PIN entry must happen in the vendor's secure PIN pad UI/secure processor, never in an app `EditText`.
- Card data from the secure reader should arrive encrypted (P2PE) or tokenised; check the app never requests clear-data mode in production.
