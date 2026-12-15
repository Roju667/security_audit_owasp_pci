#!/usr/bin/env python3
"""
First-pass scanner for security/compliance review leads.

Finds likely card data (Luhn-checked PAN, track data), PESEL, hardcoded secrets
and keys, weak crypto, TLS bypasses, risky Android flags, sensitive data in
logs, SQL string building, unsafe C calls and similar patterns.

Every hit is a LEAD to verify by reading the code, not a confirmed finding.
Matched sensitive values are masked in the output so the scan report itself
never contains full PANs, keys or passwords.

Standard library only. Usage:
    python3 scan_sensitive.py <path> [--format md|json] [--fail-on high]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Callable, Optional

SEVERITIES = ["critical", "high", "medium", "low", "info"]

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
    "build", "dist", "out", "target", ".gradle", ".idea", ".vscode",
    "__pycache__", ".venv", "venv", "env", ".tox", "Pods", "DerivedData",
    ".next", ".nuxt", "coverage", ".terraform",
}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock",
              "poetry.lock", "composer.lock", "go.sum", "gradle.lockfile"}
SKIP_SUFFIXES = (".min.js", ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif",
                 ".ico", ".pdf", ".zip", ".jar", ".aar", ".apk", ".so", ".o",
                 ".a", ".class", ".dex", ".bin", ".hex", ".woff", ".woff2",
                 ".ttf", ".otf", ".mp3", ".mp4", ".keystore", ".jks")
C_EXT = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".ino")
JVM_EXT = (".java", ".kt", ".kts", ".scala", ".groovy")

# Well-known public test card numbers (brand test cards). Reported as info.
TEST_PANS = {
    "4111111111111111", "4012888888881881", "4222222222222", "4242424242424242",
    "4000056655665556", "5555555555554444", "5105105105105100", "5200828282828210",
    "2223003122003222", "378282246310005", "371449635398431", "378734493671000",
    "6011111111111117", "6011000990139424", "3530111333300000", "3566002020360505",
    "30569309025904", "38520000023237", "6200000000000005", "4000000000000002",
    "4000000000000077", "4000000000000069", "5454545454545454", "4444333322221111",
    "4917610000000000", "4761739001010010", "4761739001010119",
}


# ---------------------------------------------------------------- helpers ---

def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def mask_pan(digits: str) -> str:
    if len(digits) < 12:
        return "*" * len(digits)
    return digits[:6] + "*" * (len(digits) - 10) + digits[-4:]


def mask_secret(value: str) -> str:
    if len(value) <= 4:
        return "****"
    return value[:2] + "****" + f"({len(value)} chars)"


PAN_CANDIDATE = re.compile(r"(?<![0-9A-Za-z])(?:\d[ -]?){12,18}\d(?![0-9A-Za-z])")


def plausible_pan(raw: str) -> Optional[str]:
    digits = re.sub(r"[ -]", "", raw)
    if not 13 <= len(digits) <= 19:
        return None
    if digits[0] not in "23456":
        return None
    if len(set(digits)) == 1:
        return None
    if not luhn_ok(digits):
        return None
    # Separators must be consistent (all spaces, all dashes, or none) to cut noise.
    seps = set(re.findall(r"[ -]", raw))
    if len(seps) > 1:
        return None
    return digits


HEX_BLOB = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{32}|[0-9A-Fa-f]{48}|[0-9A-Fa-f]{64})(?![0-9A-Fa-f])")


def scrub_pans(text: str) -> str:
    """Mask PAN-looking sequences and key-sized hex blobs in a snippet (defence in depth)."""
    def repl(m: re.Match) -> str:
        d = plausible_pan(m.group(0))
        return mask_pan(d) if d else m.group(0)
    text = PAN_CANDIDATE.sub(repl, text)
    return HEX_BLOB.sub(lambda m: m.group(0)[:2] + f"****({len(m.group(0))} hex)", text)


PESEL_W = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)


def pesel_ok(s: str) -> bool:
    if len(s) != 11 or not s.isdigit() or len(set(s)) == 1:
        return False
    month = int(s[2:4])
    day = int(s[4:6])
    if month % 20 < 1 or month % 20 > 12 or not 1 <= day <= 31:
        return False
    check = (10 - sum(int(a) * b for a, b in zip(s[:10], PESEL_W)) % 10) % 10
    return check == int(s[10])


# ------------------------------------------------------------------ rules ---

@dataclass
class Rule:
    id: str
    title: str
    severity: str
    pattern: re.Pattern
    standards: str
    exts: Optional[tuple] = None          # restrict to file suffixes
    names: Optional[tuple] = None         # restrict to file names
    validate: Optional[Callable[[re.Match], Optional[str]]] = None  # returns severity override or None to drop; "" keeps
    mask_group: Optional[int] = None      # group to mask (0 = whole match)
    masker: Callable[[str], str] = mask_secret
    note: str = ""


def _v_pan(m: re.Match) -> Optional[str]:
    d = plausible_pan(m.group(0))
    if not d:
        return None
    return "info" if d in TEST_PANS else ""


def _v_pesel(m: re.Match) -> Optional[str]:
    return "" if pesel_ok(m.group(1)) else None


def _v_secret(m: re.Match) -> Optional[str]:
    val = m.group("val")
    low = val.lower()
    placeholders = ("changeme", "change_me", "example", "xxxx", "your_", "your-",
                    "<", "${", "{{", "%s", "%(", "dummy", "placeholder", "redacted",
                    "todo", "fixme", "process.env", "os.environ", "getenv")
    if any(p in low for p in placeholders):
        return None
    if re.fullmatch(r"[*x.\-_ ]+", low):
        return None
    return ""


def _v_http(m: re.Match) -> Optional[str]:
    url = m.group(0).lower()
    benign = ("localhost", "127.0.0.1", "0.0.0.0", "10.0.2.2", "schemas.android.com",
              "www.w3.org", "xmlns", "schemas.xmlsoap.org", "schemas.microsoft.com",
              "apache.org/licenses", "example.com", "example.org", "json-schema.org",
              "ns.adobe.com", "purl.org", "xml.org", "opensource.org", "gnu.org/licenses")
    return None if any(b in url for b in benign) else ""


R = re.compile
I = re.IGNORECASE

RULES: list[Rule] = [
    # ---- Card data / PIN / identifiers
    Rule("PAN", "Possible card number (PAN, Luhn-valid)", "high",
         PAN_CANDIDATE, "PCI DSS 3.3/3.4/3.5, 6.5.5 (test data); GDPR Art.32",
         validate=_v_pan, mask_group=0,
         masker=lambda s: mask_pan(re.sub(r"[ -]", "", s)),
         note="Info severity = known public test card; still verify it is test-only."),
    Rule("TRACK2", "Possible track 2 data", "critical",
         R(r"(?<!\d);?(\d{13,19})=(\d{4})(\d{3})\d*\??"),
         "PCI DSS 3.3.1.1 (SAD must not be stored)", mask_group=0,
         masker=lambda s: "<track2 masked>"),
    Rule("TRACK1", "Possible track 1 data", "critical",
         R(r"%?B\d{13,19}\^[^^\n]{2,26}\^\d{4}"),
         "PCI DSS 3.3.1.1 (SAD must not be stored)", mask_group=0,
         masker=lambda s: "<track1 masked>"),
    Rule("SAD-FIELD", "Field/column that may hold sensitive authentication data", "high",
         R(r"\b(cvv2?|cvc2?|cid|card_?verification\w*|pin_?block|track_?[12]_?data|track[12]|emv_?tag_?57|clear_?pin)\b", I),
         "PCI DSS 3.3.1.x; PCI PIN CO1",
         exts=JVM_EXT + C_EXT + (".py", ".ts", ".js", ".go", ".cs", ".swift", ".sql", ".proto", ".rb", ".php"),
         note="Verify the value is never persisted, logged, or kept after authorisation."),
    Rule("PESEL", "Possible PESEL (Polish national ID, checksum-valid)", "medium",
         R(r"(?<![0-9A-Za-z])(\d{11})(?![0-9A-Za-z])"),
         "GDPR Art.32, Art.87; Polish UODO", validate=_v_pesel, mask_group=1,
         masker=lambda s: s[:2] + "*******" + s[-2:]),

    # ---- Secrets and keys
    Rule("PRIVKEY", "Private key material in repository", "critical",
         R(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
         "PCI DSS 3.6.1, 8.6.2; OWASP A04; MASVS-CRYPTO-2"),
    Rule("AWSKEY", "AWS access key ID", "high", R(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
         "PCI DSS 8.6.2; OWASP A02/A04", mask_group=0),
    Rule("GCPKEY", "Google API key", "medium", R(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
         "OWASP A02; MASVS-CRYPTO-2", mask_group=0,
         note="Android Maps/Firebase keys are often public by design; check restrictions."),
    Rule("SECRET-ASSIGN", "Hardcoded credential or secret", "high",
         R(r"(?i)\b[\w.\-]*(password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|private[_\-]?key)\b[\"']?\s*[:=]\s*[\"'](?P<val>[^\"'\s]{6,})[\"']"),
         "PCI DSS 8.6.2, 3.6.1; OWASP A04/A07; MASVS-CRYPTO-2", validate=_v_secret,
         mask_group=2),  # group index of val (1=name,2=val)
    Rule("HEXKEY", "Hardcoded hex key (16/24/32 bytes) near key-like name", "critical",
         R(r"(?i)\b\w*(key|kek|bdk|ipek|tmk|tpk|zmk|zpk|pek|dek|mek|kbpk|secret)\w*\b[\"']?\s*[:=]\s*(?:\w+\(\s*)?[\"']?(?:0x)?([0-9a-f]{32}|[0-9a-f]{48}|[0-9a-f]{64})\b"),
         "PCI PIN CO6 (keys only in SCD/encrypted); PCI DSS 3.6/3.7; MASVS-CRYPTO-2",
         mask_group=2),
    Rule("BYTEKEY", "Hardcoded key as byte array", "critical",
         R(r"(?i)\w*(key|kek|bdk|ipek|secret)\w*\s*(?:\[\s*\d*\s*\])?\s*[:=]\s*(?:byteArrayOf\(|new\s+byte\s*\[\s*\]\s*\{|\{)\s*(?:\(byte\)\s*)?(?:0x[0-9a-f]{1,2}\w*\s*,\s*(?:\(byte\)\s*)?){15,}(?:0x[0-9a-f]{1,2}\w*)?"),
         "PCI PIN CO6; PCI DSS 3.6; MASVS-CRYPTO-2", mask_group=0,
         masker=lambda s: s.split("=")[0] + "= <bytes masked>"),
    Rule("TESTKEY", "Well-known test/default key value", "high",
         R(r"(?i)\b(0123456789abcdeffedcba9876543210|0123456789abcdef0123456789abcdef|0{32}|f{32}|11{16})\b"),
         "PCI PIN CO2/CO5 (no test keys in production)",
         note="Fine in unit tests; a finding if reachable from production builds."),

    # ---- Crypto
    Rule("WEAK-CIPHER", "Weak/legacy cipher", "high",
         R(r"[\"'](DES|RC4|ARCFOUR|RC2|Blowfish)(/[^\"']*)?[\"']|\bEVP_(des|rc4|rc2|bf)_\w+\(|\bDES_ecb_encrypt\b"),
         "OWASP A04; PCI DSS 4.2.1/3.6; PCI PIN (single DES prohibited); MASVS-CRYPTO-1"),
    Rule("TDES", "Triple DES in use", "low",
         R(r"[\"']DESede(/[^\"']*)?[\"']|\bEVP_des_ede3?\w*\(|\bTripleDES\b|\bDES_ede[23]\w*\("),
         "PCI PIN (TDEA must be at least double length; AES preferred); OWASP A04",
         note="Still common in payments (DUKPT/TR-31); confirm key length and migration plan to AES."),
    Rule("ECB", "ECB mode", "high",
         R(r"(?i)[\"'][a-z0-9]+/ECB/[^\"']*[\"']|Cipher\.getInstance\(\s*[\"']AES[\"']\s*\)|\bAES\.MODE_ECB\b|\bEVP_aes_\d+_ecb\b|\bmodes\.ECB\("),
         "OWASP A04; MASVS-CRYPTO-1",
         note="Cipher.getInstance(\"AES\") defaults to ECB on Java/Android. ECB is acceptable only for single-block key encryption inside approved key-management schemes."),
    Rule("WEAK-HASH", "MD5/SHA-1 used", "medium",
         R(r"(?i)MessageDigest\.getInstance\(\s*[\"'](MD5|SHA-?1)[\"']|hashlib\.(md5|sha1)\(|createHash\(\s*[\"'](md5|sha1)[\"']|\bDigestUtils\.(md5|sha1)\w*\(|\b(MD5|SHA1)_(Init|Update|Final)\b|\bEVP_(md5|sha1)\(\)"),
         "OWASP A04; PCI DSS 3.5.1.1, 8.3.2; MASVS-CRYPTO-1",
         note="Acceptable for non-security checksums; a finding for passwords, signatures, PAN hashing or integrity."),
    Rule("WEAK-RANDOM", "Non-cryptographic RNG", "medium",
         R(r"\bnew\s+Random\s*\(|\bjava\.util\.Random\b|\bkotlin\.random\.Random\b|\bMath\.random\s*\(|(?<![\w.])s?rand\s*\(|\brandom\.(random|randint|choice|randrange)\s*\("),
         "OWASP A04; PCI PIN CO2; MASVS-CRYPTO-1",
         note="A finding only if used for keys, tokens, OTPs, nonces, session IDs or IDs that must be unguessable."),
    Rule("STATIC-IV", "Static/zero IV or nonce", "high",
         R(r"(?i)(IvParameterSpec|GCMParameterSpec)\s*\([^)]*(new\s+byte\s*\[\s*\d+\s*\]|ByteArray\(\s*\d+\s*\)|\"[^\"]+\"\.(getBytes|toByteArray))"),
         "OWASP A04; MASVS-CRYPTO-1"),

    # ---- TLS / transport
    Rule("TLS-BYPASS", "TLS certificate/hostname validation disabled", "critical",
         R(r"(?i)ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|setHostnameVerifier\s*\(\s*\{?[^)]*->\s*true|verify\s*\([^)]*\)\s*(:\s*Boolean)?\s*[{=]\s*(return\s+)?true|checkServerTrusted\s*\([^)]*\)\s*(:\s*Unit)?\s*\{\s*\}|handler\.proceed\(\)|\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[=:]\s*[\"']?0|InsecureSkipVerify\s*:\s*true|SSL_VERIFY_NONE|CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*0|ServerCertificateValidationCallback\s*=.*true|trustAllCerts|TrustAllManager"),
         "OWASP A04; PCI DSS 4.2.1; MASVS-NETWORK-1"),
    Rule("OLD-TLS", "Obsolete TLS/SSL protocol", "high",
         R(r"[\"'](SSLv2|SSLv3|TLSv1|TLSv1\.1)[\"']|\b(SSLv3_method|TLSv1_method|TLSv1_1_method)\b|PROTOCOL_(SSLv3|TLSv1|TLSv1_1)\b"),
         "PCI DSS 4.2.1; OWASP A04; MASVS-NETWORK-1"),
    Rule("CLEARTEXT-URL", "Cleartext http:// endpoint", "low",
         R(r"http://[A-Za-z0-9.\-]+[^\s\"'<>)]*"),
         "PCI DSS 4.2.1; OWASP A04; MASVS-NETWORK-1", validate=_v_http,
         exts=JVM_EXT + C_EXT + (".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".cs", ".swift", ".xml",
                                 ".json", ".yml", ".yaml", ".properties", ".env", ".conf", ".ini", ".gradle", ".plist", ".m", ".dart")),

    # ---- Android / iOS
    Rule("AND-DEBUGGABLE", "android:debuggable=\"true\"", "high",
         R(r"android:debuggable\s*=\s*\"true\""), "MASVS-RESILIENCE/CODE; OWASP A02; M8",
         names=("AndroidManifest.xml",)),
    Rule("AND-BACKUP", "android:allowBackup=\"true\"", "medium",
         R(r"android:allowBackup\s*=\s*\"true\""), "MASVS-STORAGE-1; M9",
         names=("AndroidManifest.xml",),
         note="OK if sensitive files are excluded via dataExtractionRules/fullBackupContent."),
    Rule("AND-CLEARTEXT", "Cleartext traffic allowed", "high",
         R(r"usesCleartextTraffic\s*=\s*\"true\"|cleartextTrafficPermitted\s*=\s*\"true\""),
         "MASVS-NETWORK-1; PCI DSS 4.2.1; M5", exts=(".xml",)),
    Rule("AND-EXPORTED", "Exported Android component (review permission protection)", "info",
         R(r"android:exported\s*=\s*\"true\""), "MASVS-PLATFORM-1; M8",
         names=("AndroidManifest.xml",)),
    Rule("AND-WORLD", "World-readable/writable file mode", "high",
         R(r"MODE_WORLD_(READABLE|WRITEABLE)"), "MASVS-STORAGE-1; M9"),
    Rule("WEBVIEW", "Risky WebView setting", "medium",
         R(r"setJavaScriptEnabled\s*\(\s*true\s*\)|javaScriptEnabled\s*=\s*true|addJavascriptInterface\s*\(|setAllowUniversalAccessFromFileURLs\s*\(\s*true|setAllowFileAccessFromFileURLs\s*\(\s*true|allowUniversalAccessFromFileURLs\s*=\s*true"),
         "MASVS-PLATFORM-2; OWASP A05; M4"),
    Rule("AND-PENDINGINTENT", "Mutable PendingIntent", "medium",
         R(r"PendingIntent\.FLAG_MUTABLE"), "MASVS-PLATFORM-1"),
    Rule("IOS-ATS", "iOS App Transport Security relaxed", "medium",
         R(r"<key>NSAllowsArbitraryLoads</key>\s*<true\s*/>"), "MASVS-NETWORK-1; M5",
         exts=(".plist",)),

    # ---- Logging of sensitive data
    Rule("LOG-SENSITIVE", "Sensitive value possibly logged", "high",
         R(r"(?i)\b(Log\.[vdiwe]|Timber\.[vdiwe]|println|print|printf|fprintf|NSLog|os_log|console\.(log|debug|info|warn|error)|log(ger)?\.(trace|debug|info|warn|warning|error|fatal|critical)|logging\.(debug|info|warning|error)|syslog|LOG_[A-Z]+|TRACE\w*)\s*\(.*\b(pan|card_?(no|num|number)|cvv2?|cvc2?|pin(_?block|_?code|_?data)?|track_?[12]?(_?data)?|password|passwd|pwd|secret|api_?key|token|session_?id|pesel|iban|ssn|ksn|ipek|bdk|kek|key_?data|plain_?key|clear_?key)\b"),
         "PCI DSS 3.3/3.4, 10.3; GDPR Art.5/32; OWASP A09; MASVS-STORAGE-2",
         note="Check what the variable actually contains and whether it is masked."),
    Rule("CRASH-SENSITIVE", "Sensitive value sent to crash/analytics SDK", "high",
         R(r"(?i)\b(Crashlytics|FirebaseCrashlytics\.getInstance\(\)|Sentry|Bugsnag|logEvent|setCustomKey|setUserProperty|analytics\.\w+|track(Event)?)\s*[.(].*\b(pan|card_?number|cvv|pin|password|email|phone|pesel|iban|token)\b"),
         "PCI DSS 3.4; GDPR Art.5/28/44; MASVS-PRIVACY; M6"),

    # ---- Injection / dangerous APIs
    Rule("SQL-CONCAT", "SQL built by string concatenation/interpolation", "high",
         R(r"(?i)([\"'`][^\"'`\n]*\b(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^\"'`\n]*([\"'`]\s*\+|\$\{|\$[a-z_])|\bf[\"'][^\"'\n]*\b(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^\"'\n]*\{|(rawQuery|execSQL|executeQuery|executeUpdate|createNativeQuery|createQuery)\s*\([^)]*\+)"),
         "OWASP A05; PCI DSS 6.2.4; MASVS-CODE-4"),
    Rule("CMD-EXEC", "OS command execution (check for user input)", "medium",
         R(r"Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.(system|popen)\s*\(|child_process\.(exec|execSync)\s*\(|(?<![\w.])(system|popen)\s*\("),
         "OWASP A05; PCI DSS 6.2.4"),
    Rule("DESERIALIZE", "Unsafe deserialisation", "high",
         R(r"\bObjectInputStream\s*\(|\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bBinaryFormatter\b|\bXMLDecoder\s*\(|\bunserialize\s*\(|\bMarshal\.load\b"),
         "OWASP A08; PCI DSS 6.2.4"),
    Rule("XXE", "XML parser possibly allowing external entities", "low",
         R(r"DocumentBuilderFactory\.newInstance\(\)|SAXParserFactory\.newInstance\(\)|XMLInputFactory\.newInstance\(\)|etree\.XMLParser\("),
         "OWASP A02", note="Check that DTDs/external entities are disabled."),
    Rule("XSS-SINK", "Raw HTML sink", "medium",
         R(r"dangerouslySetInnerHTML|\.innerHTML\s*=|\bv-html\b|\|\s*safe\b|\bbypassSecurityTrust\w+\(|document\.write\s*\("),
         "OWASP A05; PCI DSS 6.2.4"),
    Rule("CORS-WILDCARD", "Permissive CORS", "medium",
         R(r"(?i)Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|allowedOrigins?\s*\(?\s*[\"']\*|origin\s*:\s*(true|[\"']\*[\"'])"),
         "OWASP A01/A02"),
    Rule("SWALLOW-EXC", "Exception swallowed (check fail-closed behaviour)", "low",
         R(r"catch\s*\([^)]*\)\s*\{\s*\}|except(\s+\w+(\s+as\s+\w+)?)?\s*:\s*pass\b"),
         "OWASP A10:2025",
         note="A finding when around auth, crypto, payment or validation logic."),

    # ---- C / native
    Rule("C-UNSAFE", "Unbounded C string function", "medium",
         R(r"(?<![\w.])(strcpy|strcat|sprintf|vsprintf|gets|wcscpy|wcscat)\s*\("),
         "OWASP A05/A10; PCI DSS 6.2.4; MASVS-CODE-4", exts=C_EXT),
    Rule("C-MEMSET-SECRET", "memset on secret buffer (may be optimised away)", "medium",
         R(r"(?i)(?<![\w.])memset\s*\(\s*&?\w*(key|pin|secret|pwd|passw|pan|track|kek|ipek)\w*"),
         "PCI PIN CO6 (secure zeroisation); PCI DSS 3.3", exts=C_EXT,
         note="Use explicit_bzero/memset_s/SecureZeroMemory or a volatile wipe."),
    Rule("JVM-STRING-SECRET", "PIN/password/key held in immutable String", "low",
         R(r"(?i)\b(val|var)\s+\w*(pin|passw|secret|key)\w*\s*:\s*String\b|\bString\s+\w*(pin|passw|secretkey|privatekey)\w*\s*[=;]"),
         "PCI PIN CO1/CO6; MASVS-STORAGE", exts=JVM_EXT,
         note="Prefer CharArray/ByteArray and wipe after use."),
]


@dataclass
class Hit:
    rule: str
    title: str
    severity: str
    file: str
    line: int
    snippet: str
    standards: str
    note: str = ""


# ------------------------------------------------------------------ scan ----

def is_binary(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return b"\0" in f.read(8192)
    except OSError:
        return True


def applicable(rule: Rule, fname: str) -> bool:
    if rule.names and os.path.basename(fname) not in rule.names:
        return False
    if rule.exts and not fname.lower().endswith(rule.exts):
        return False
    return True


def mask_line(line: str, spans: list[tuple[int, int, str]]) -> str:
    """Replace sensitive spans (non-overlapping, applied right to left)."""
    spans = sorted(spans, key=lambda t: t[0])
    kept, last_end = [], -1
    for st, en, rep in spans:
        if st >= last_end:
            kept.append((st, en, rep))
            last_end = en
    for st, en, rep in reversed(kept):
        line = line[:st] + rep + line[en:]
    return line


def scan_file(path: str, root: str, max_hits_per_rule_file: int = 20) -> list[Hit]:
    hits: list[Hit] = []
    rel = os.path.relpath(path, root)
    rules = [r for r in RULES if applicable(r, path)]
    if not rules:
        return hits
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return hits
    per_rule: dict[str, int] = {}
    for lineno, line in enumerate(lines, 1):
        if len(line) > 5000:  # minified/generated
            continue
        line_hits: list[tuple[Rule, str]] = []
        spans: list[tuple[int, int, str]] = []
        for rule in rules:
            matched_sev = None
            for m in rule.pattern.finditer(line):
                sev = rule.severity
                if rule.validate:
                    v = rule.validate(m)
                    if v is None:
                        continue
                    if v:
                        sev = v
                if rule.mask_group is not None:
                    try:
                        st, en = m.span(rule.mask_group)
                    except IndexError:
                        st, en = m.span(0)
                    if st >= 0:
                        spans.append((st, en, rule.masker(line[st:en])))
                if matched_sev is None or SEVERITIES.index(sev) < SEVERITIES.index(matched_sev):
                    matched_sev = sev
            if matched_sev is not None:
                line_hits.append((rule, matched_sev))
        if not line_hits:
            continue
        # One masked snippet per line, so a secret found by one rule is never
        # shown in clear by another rule that matched the same line.
        snippet = scrub_pans(mask_line(line, spans)).strip()
        if len(snippet) > 200:
            snippet = snippet[:197] + "..."
        for rule, sev in line_hits:
            n = per_rule.get(rule.id, 0)
            if n >= max_hits_per_rule_file:
                continue
            per_rule[rule.id] = n + 1
            hits.append(Hit(rule.id, rule.title, sev, rel, lineno, snippet,
                            rule.standards, rule.note))
    return hits


def walk(root: str, max_size: int) -> list[str]:
    files = []
    if os.path.isfile(root):
        return [root]
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if fn in SKIP_FILES or fn.lower().endswith(SKIP_SUFFIXES):
                continue
            p = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(p) > max_size:
                    continue
            except OSError:
                continue
            if is_binary(p):
                continue
            files.append(p)
    return files


# ---------------------------------------------------------------- output ----

def to_markdown(hits: list[Hit], root: str, nfiles: int) -> str:
    out = [f"# Sensitive-pattern scan: `{root}`", "",
           f"Files scanned: {nfiles} · Hits: {len(hits)}", "",
           "Every hit is a lead to verify, not a confirmed finding. Sensitive values are masked.", ""]
    out += ["| Severity | Count |", "|---|---|"]
    for s in SEVERITIES:
        c = sum(1 for h in hits if h.severity == s)
        if c:
            out.append(f"| {s} | {c} |")
    out.append("")
    by_rule: dict[str, list[Hit]] = {}
    for h in hits:
        by_rule.setdefault(h.rule, []).append(h)
    order = sorted(by_rule.items(),
                   key=lambda kv: (min(SEVERITIES.index(h.severity) for h in kv[1]), kv[0]))
    for rid, hs in order:
        top = min(hs, key=lambda h: SEVERITIES.index(h.severity))
        out.append(f"## [{top.severity.upper()}] {rid}: {top.title} ({len(hs)})")
        out.append(f"_Maps to: {top.standards}_")
        if top.note:
            out.append(f"_Note: {top.note}_")
        out.append("")
        for h in hs[:200]:
            sev = f" [{h.severity}]" if h.severity != top.severity else ""
            snippet = h.snippet.replace("`", "'")
            out.append(f"- `{h.file}:{h.line}`{sev} — `{snippet}`")
        if len(hs) > 200:
            out.append(f"- … {len(hs) - 200} more")
        out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--max-size", type=int, default=2_000_000, help="skip files larger than N bytes")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="info")
    ap.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if any hit at or above this severity (for CI)")
    args = ap.parse_args()

    root = os.path.abspath(args.path)
    if not os.path.exists(root):
        print(f"error: {root} does not exist", file=sys.stderr)
        return 2
    files = walk(root, args.max_size)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    hits: list[Hit] = []
    for p in files:
        hits.extend(scan_file(p, base))
    cutoff = SEVERITIES.index(args.min_severity)
    hits = [h for h in hits if SEVERITIES.index(h.severity) <= cutoff]
    hits.sort(key=lambda h: (SEVERITIES.index(h.severity), h.rule, h.file, h.line))

    if args.format == "json":
        print(json.dumps({"root": root, "files_scanned": len(files),
                          "hits": [h.__dict__ for h in hits]}, indent=2))
    else:
        print(to_markdown(hits, root, len(files)))

    if args.fail_on:
        lim = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(h.severity) <= lim for h in hits):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
