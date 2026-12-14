#!/usr/bin/env python3
"""CoreLink crypto scan: weak cryptography and post-quantum readiness.

Checks source files (Python, Go, JavaScript/TypeScript, Java/Kotlin, C#, Ruby,
PHP) and committed certificates for:
  - broken or weak cryptography that is wrong today: DES, 3DES, RC4, Blowfish,
    ECB mode, RSA keys under 2048 bits, TLS below 1.2, certificate
    verification turned off, MD5 and SHA-1, non-cryptographic random numbers
    used for keys, tokens or passwords
  - quantum-vulnerable public-key cryptography (RSA, ECDSA, ECDH, DH, X25519,
    Ed25519, RS/ES/PS JWT algorithms), listed as an inventory with the NIST
    post-quantum replacement, so a team knows what has to move
  - post-quantum algorithms already in use (ML-KEM, ML-DSA, SLH-DSA, hybrid
    X25519MLKEM768), counted as ready
  - certificates committed to the repository: key algorithm and size,
    signature algorithm, quantum status and expiry

It can also write a CycloneDX 1.6 cryptography bill of materials (CBOM).

Runs as a GitHub Action (action.yml), a pre-commit hook or by hand:
  python3 crypto_scan.py [FILE ...]

Standard library only. It matches patterns line by line, so it reports exact
line numbers; it flags patterns, not proven weaknesses. A line containing
"corelink-crypto:allow" (or a nosec / nolint:gosec marker) is skipped, and .corelink-crypto-ignore lists path
globs to skip.
"""

import argparse
import base64
import datetime
import fnmatch
import json
import os
import re
import subprocess
import uuid
from dataclasses import dataclass, field

SEVERITIES = {"info": 0, "medium": 1, "high": 2, "critical": 3}
TRIAL_URL = ("https://usecorelink.com/create-account?trial=1"
             "&utm_source=github&utm_medium=crypto-scan-action")
ALLOW_MARKER = "corelink-crypto:allow"
IGNORE_FILE = ".corelink-crypto-ignore"
SOURCE_EXT = {".py", ".go", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt",
              ".cs", ".rb", ".php", ".rs", ".swift", ".scala"}
CERT_EXT = {".pem", ".crt", ".cer", ".cert"}
SKIP_DIRS = ("node_modules/", "vendor/", "dist/", "build/", ".git/", "third_party/", "site-packages/")
MAX_BYTES = 1_000_000

REPLACE_KEX = "Plan a move to ML-KEM (FIPS 203), or a hybrid such as X25519MLKEM768 in TLS."
REPLACE_SIG = "Plan a move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures."


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    severity: str
    message: str
    algorithm: str = ""
    kind: str = "weak"          # weak, quantum-vulnerable, post-quantum, certificate
    extra: dict = field(default_factory=dict)


# (rule, severity, algorithm, kind, primitive, regex, message)
RULES = [
    ("broken-cipher", "high", "DES", "weak", "block-cipher",
     r"\b(DES\.new|DES3\.new|algorithms\.TripleDES|des\.NewCipher|des\.NewTripleDESCipher|"
     r"['\"](des|des-ede3|des-ede3-cbc|des-cbc|3des|DESede)(/[A-Za-z0-9]+)*['\"]|TripleDESCryptoServiceProvider|DESCryptoServiceProvider|"
     r"TripleDES\.Create|DES\.Create|Cipher\.getInstance\(\s*\"(DES|DESede))",
     "DES and 3DES are broken or deprecated. Use AES-256-GCM or ChaCha20-Poly1305."),
    ("broken-cipher", "high", "RC4", "weak", "stream-cipher",
     r"\b(ARC4\.new|algorithms\.ARC4|rc4\.NewCipher|['\"](rc4|arcfour)['\"]|Cipher\.getInstance\(\s*\"(RC4|ARCFOUR))",
     "RC4 is broken. Use AES-256-GCM or ChaCha20-Poly1305."),
    ("broken-cipher", "high", "Blowfish", "weak", "block-cipher",
     r"\b(Blowfish\.new|algorithms\.Blowfish|blowfish\.NewCipher|['\"](bf|bf-cbc|blowfish)['\"]|Cipher\.getInstance\(\s*\"Blowfish)",
     "Blowfish has a 64-bit block and is unsafe for large volumes. Use AES-256-GCM."),
    ("ecb-mode", "high", "AES-ECB", "weak", "block-cipher",
     r"(\bMODE_ECB\b|modes\.ECB\(|['\"]aes-(128|192|256)-ecb['\"]|/ECB/|CipherMode\.ECB|NewECB)",
     "ECB mode leaks patterns in the data. Use an authenticated mode such as GCM."),
    ("weak-tls", "high", "TLS<1.2", "weak", "other",
     r"(PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)\b|TLSVersion\.(TLSv1|TLSv1_1|SSLv3)\b|tls\.Version(SSL30|TLS10|TLS11)\b|"
     r"['\"](SSLv3|TLSv1|TLSv1\.1|TLSv1_method|TLSv1_1_method)['\"]|SslProtocols\.(Ssl3|Tls|Tls11)\b|"
     r"(minVersion|secureProtocol)\s*[:=]\s*['\"](TLSv1|TLSv1\.1|TLSv1_method|TLSv1_1_method)['\"])",
     "TLS 1.0, TLS 1.1 and SSL are broken. Require TLS 1.2 or later, preferably 1.3."),
    ("verification-disabled", "high", "TLS", "weak", "other",
     r"(\bverify\s*=\s*False\b|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|CERT_NONE\b|"
     r"NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*\]?\s*=\s*['\"]?0|ServerCertificateValidationCallback\s*=.*=>\s*true|"
     r"VERIFY_NONE\b|check_hostname\s*=\s*False)",
     "Certificate verification is turned off, so anyone on the network can intercept the connection."),
    ("weak-hash", "medium", "MD5", "weak", "hash",
     r"(\bhashlib\.md5\b|\bmd5\.(New|Sum)\b|createHash\(\s*['\"]md5['\"]|MessageDigest\.getInstance\(\s*\"MD5\"|"
     r"\bMD5\.Create\(|\bDigest::MD5\b|\bmd5\(|\bMD5CryptoServiceProvider\b)",
     "MD5 is broken for security. Fine for a non-security checksum; otherwise use SHA-256 or later."),
    ("weak-hash", "medium", "SHA-1", "weak", "hash",
     r"(\bhashlib\.sha1\b|\bsha1\.(New|Sum)\b|createHash\(\s*['\"]sha1['\"]|MessageDigest\.getInstance\(\s*\"SHA-?1\"|"
     r"\bSHA1\.Create\(|\bDigest::SHA1\b|\bsha1\(|hashes\.SHA1\(|\bSHA1CryptoServiceProvider\b|['\"]sha1WithRSAEncryption['\"])",
     "SHA-1 has practical collisions. Fine for a non-security checksum; otherwise use SHA-256 or later."),
    ("pqc-in-use", "info", "ML-KEM / ML-DSA / SLH-DSA", "post-quantum", "",
     r"(?i)(\bml[-_]?kem([-_]?(512|768|1024))?\b|\bkyber([-_]?(512|768|1024))?\b|\bml[-_]?dsa([-_]?(44|65|87))?\b|\bdilithium[235]?\b|"
     r"\bslh[-_]?dsa\b|\bsphincs\+?|X25519MLKEM768|X25519Kyber768)",
     "Post-quantum algorithm in use."),
    ("quantum-vulnerable-kex", "info", "ECDH / X25519", "quantum-vulnerable", "key-agree",
     r"(\bx25519\.X25519PrivateKey\b|\becdh\.X25519\(\)|\bcurve25519\.X25519\(|\bec\.ECDH\(|\bcreateECDH\(|\becdh\.(P256|P384|P521|X25519)\(|"
     r"KeyAgreement\.getInstance\(\s*\"(ECDH|X25519|XDH)\"|\bECDiffieHellman\w*)",
     "Elliptic-curve key agreement can be broken by a large quantum computer. " + REPLACE_KEX),
    ("quantum-vulnerable-kex", "info", "DH", "quantum-vulnerable", "key-agree",
     r"(\bdh\.generate_parameters\(|\bcreateDiffieHellman(Group)?\(|KeyAgreement\.getInstance\(\s*\"DH\"|\bDiffieHellman\.(Create|new)\b)",
     "Finite-field Diffie-Hellman can be broken by a large quantum computer. " + REPLACE_KEX),
    ("quantum-vulnerable-sig", "info", "ECDSA", "quantum-vulnerable", "signature",
     r"(\bec\.generate_private_key\(|\becdsa\.(GenerateKey|Sign|SignASN1)\b|\bECDSA\.(generate|Create)\(|"
     r"generateKeyPair(Sync)?\(\s*['\"]ec['\"]|KeyPairGenerator\.getInstance\(\s*\"EC\"|Signature\.getInstance\(\s*\"SHA\d+withECDSA\"|"
     r"['\"]ES(256|384|512)['\"]|SigningMethodES(256|384|512)\b)",
     "ECDSA signatures can be forged by a large quantum computer. " + REPLACE_SIG),
    ("quantum-vulnerable-sig", "info", "Ed25519", "quantum-vulnerable", "signature",
     r"(\bed25519\.(Ed25519PrivateKey|GenerateKey|Sign|NewKeyFromSeed)\b|generateKeyPair(Sync)?\(\s*['\"]ed25519['\"]|"
     r"alg(orithm)?['\"]?\s*[:=]\s*['\"]EdDSA['\"]|SigningMethodEdDSA\b|Signature\.getInstance\(\s*\"Ed25519\")",
     "Ed25519 signatures can be forged by a large quantum computer. " + REPLACE_SIG),
    ("quantum-vulnerable-pke", "info", "RSA", "quantum-vulnerable", "pke",
     r"(\brsa\.generate_private_key\(|\bRSA\.generate\(|\brsa\.GenerateKey\(|generateKeyPair(Sync)?\(\s*['\"]rsa['\"]|"
     r"KeyPairGenerator\.getInstance\(\s*\"RSA\"|\bRSA\.Create\(|\bRSACryptoServiceProvider\b|\bOpenSSL::PKey::RSA\b|"
     r"['\"](RS|PS)(256|384|512)['\"]|SigningMethod(RS|PS)(256|384|512)\b)",
     "RSA can be broken by a large quantum computer. " + REPLACE_KEX + " " + REPLACE_SIG),
]
COMPILED = [(r, s, a, k, p, re.compile(rx), m) for (r, s, a, k, p, rx, m) in RULES]

RSA_SIZE = re.compile(r"(?:key_size\s*=\s*|rsa\.GenerateKey\([^,]+,\s*|RSA\.generate\(\s*|modulusLength\s*:\s*|"
                      r"\.initialize\(\s*|RSA\.Create\(\s*|new\s+RSACryptoServiceProvider\(\s*|PKey::RSA\.(?:new|generate)\(\s*)(\d{3,5})\b")
SECRET_WORD = re.compile(r"(?i)(password|passwd|secret|api[_-]?key|private[_-]?key|salt|\botp\b|csrf|"
                         r"(reset|access|auth|refresh|session|bearer|api|invite|verification|csrf)[_-]?token|"
                         r"\btoken\s*[:=])")
BARE_TOKEN = re.compile(r"(?i)(\btoken\s*[:=]|\bsalt\b)")
STRONG_SECRET = re.compile(r"(?i)(gen\w*secret|secret\w*\s*[:=(]|password\w*\s*[:=(]|api[_-]?key\w*\s*[:=(])")
NOT_SECRET = re.compile(r"(?i)(tokens\b|token_?ids?|tokenizer|num_tokens|max_tokens|storybook|mock|fake|dummy)")
INSECURE_RAND = re.compile(r"(\brandom\.(random|randint|choice|choices|getrandbits|randrange)\(|\bMath\.random\(\)|"
                           r"\brand\.(Intn|Int63|Int31n|Float64|Perm)\(|\bnew\s+Random\(\)|\bmt_rand\(|\bRandom\.Next\()")
GO_MATH_RAND_READ = re.compile(r"\brand\.Read\(")
SUPPRESS = re.compile(r"(corelink-crypto:allow|\bnosec\b|nolint:[^\n]*gosec|NOSONAR)")
LOCAL = re.compile(r"(?i)(localhost|127\.0\.0\.1|\[::1\]|loopback)")
COMMENT = re.compile(r"^\s*(#|//|\*|/\*|--|<!--)")

FULL_NAMES = {"DES": "DES / 3DES", "RC4": "RC4", "Blowfish": "Blowfish"}


def load_ignores(root="."):
    p = os.path.join(root, IGNORE_FILE)
    globs = []
    if os.path.exists(p):
        with open(p, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                ln = ln.strip()
                if ln and not ln.startswith("#"):
                    globs.append(ln)
    return globs


def ignored(path, globs):
    norm = path.replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    if any(("/" + norm).find("/" + d) >= 0 for d in SKIP_DIRS):
        return True
    return any(fnmatch.fnmatch(norm, g) or fnmatch.fnmatch(norm, g.rstrip("/") + "/*") for g in globs)


def scan_source(path, text):
    findings = []
    lines = text.splitlines()
    go_math_rand = path.endswith(".go") and '"math/rand' in text and '"crypto/rand"' not in text
    for i, line in enumerate(lines):
        if SUPPRESS.search(line) or COMMENT.match(line) or len(line) > 2000:
            continue
        seen = set()
        for rule, sev, alg, kind, prim, rx, msg in COMPILED:
            if (rule, alg) in seen:
                continue
            if rx.search(line):
                if rule == "weak-hash" and re.search(r"(?i)hmac", line):
                    continue  # HMAC-MD5 / HMAC-SHA1 are not broken by collisions
                seen.add((rule, alg))
                if rule == "verification-disabled" and LOCAL.search(" ".join(lines[max(0, i - 3):i + 2])):
                    sev = "medium"  # loopback traffic: worth a look, not a blocker
                findings.append(Finding(path, i + 1, rule, sev, msg, alg, kind, {"primitive": prim}))
        m = RSA_SIZE.search(line)
        if m and "rsa" in (line.lower() + " " + " ".join(lines[max(0, i - 3):i]).lower()):
            bits = int(m.group(1))
            if bits < 2048:
                findings.append(Finding(path, i + 1, "short-rsa-key", "high",
                                        f"RSA key of {bits} bits is too short. Use at least 3072 bits, "
                                        "and plan for post-quantum replacement.", f"RSA-{bits}", "weak", {"primitive": "pke"}))
        if INSECURE_RAND.search(line) or (go_math_rand and GO_MATH_RAND_READ.search(line)):
            context = " ".join(lines[max(0, i - 3):i + 1])
            if (SECRET_WORD.search(line) or STRONG_SECRET.search(context)) and not NOT_SECRET.search(context):
                bare = BARE_TOKEN.search(line) and not STRONG_SECRET.search(context) and not re.search(
                    r"(?i)(password|passwd|secret|api[_-]?key|private[_-]?key|csrf|\botp\b|"
                    r"(reset|access|auth|refresh|session|bearer|api|invite|verification)[_-]?token)", line)
                findings.append(Finding(path, i + 1, "insecure-random", "medium" if bare else "high",
                                        "A non-cryptographic random generator appears to make a token, key or password. "
                                        "Use secrets / crypto.randomBytes / crypto/rand / SecureRandom.",
                                        "non-CSPRNG", "weak", {"primitive": "drbg"}))
    return findings


# ---------------------------------------------------------------- certificates

OIDS = {
    "1.2.840.113549.1.1.1": ("RSA", "quantum-vulnerable"),
    "1.2.840.113549.1.1.5": ("SHA1withRSA", "quantum-vulnerable"),
    "1.2.840.113549.1.1.4": ("MD5withRSA", "quantum-vulnerable"),
    "1.2.840.113549.1.1.11": ("SHA256withRSA", "quantum-vulnerable"),
    "1.2.840.113549.1.1.12": ("SHA384withRSA", "quantum-vulnerable"),
    "1.2.840.113549.1.1.13": ("SHA512withRSA", "quantum-vulnerable"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", "quantum-vulnerable"),
    "1.2.840.10045.2.1": ("EC", "quantum-vulnerable"),
    "1.2.840.10045.4.1": ("SHA1withECDSA", "quantum-vulnerable"),
    "1.2.840.10045.4.3.2": ("SHA256withECDSA", "quantum-vulnerable"),
    "1.2.840.10045.4.3.3": ("SHA384withECDSA", "quantum-vulnerable"),
    "1.2.840.10045.4.3.4": ("SHA512withECDSA", "quantum-vulnerable"),
    "1.3.101.110": ("X25519", "quantum-vulnerable"),
    "1.3.101.111": ("X448", "quantum-vulnerable"),
    "1.3.101.112": ("Ed25519", "quantum-vulnerable"),
    "1.3.101.113": ("Ed448", "quantum-vulnerable"),
    "1.2.840.10040.4.1": ("DSA", "quantum-vulnerable"),
    "1.2.840.10040.4.3": ("SHA1withDSA", "quantum-vulnerable"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "post-quantum"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "post-quantum"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "post-quantum"),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", "post-quantum"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", "post-quantum"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", "post-quantum"),
}
for n in range(20, 32):
    OIDS[f"2.16.840.1.101.3.4.3.{n}"] = (f"SLH-DSA ({n})", "post-quantum")
CURVES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521", "1.3.132.0.10": "secp256k1"}
WEAK_SIG = {"SHA1withRSA", "MD5withRSA", "SHA1withECDSA", "SHA1withDSA"}
PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")


def der_read(buf, pos):
    tag = buf[pos]
    pos += 1
    ln = buf[pos]
    pos += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    return tag, buf[pos:pos + ln], pos + ln


def der_children(content):
    out, pos = [], 0
    while pos < len(content):
        tag, val, pos = der_read(content, pos)
        out.append((tag, val))
    return out


def oid_str(b):
    first = b[0]
    parts = [first // 40, first % 40]
    v = 0
    for byte in b[1:]:
        v = (v << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def der_time(tag, val):
    s = val.decode("ascii", "replace")
    try:
        if tag == 0x17:
            return datetime.datetime.strptime(s, "%y%m%d%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
        return datetime.datetime.strptime(s, "%Y%m%d%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def cn_of(name_der):
    for _, rdn in der_children(name_der):
        for _, atv in der_children(rdn):
            parts = der_children(atv)
            if len(parts) == 2 and parts[0][0] == 0x06 and oid_str(parts[0][1]) == "2.5.4.3":
                return parts[1][1].decode("utf-8", "replace")
    return ""


def parse_cert(der):
    _, cert, _ = der_read(der, 0)
    tbs = der_children(cert)[0][1]
    items = der_children(tbs)
    if items and items[0][0] == 0xA0:
        items = items[1:]
    sig_alg = oid_str(der_children(items[1][1])[0][1])
    issuer = cn_of(items[2][1])
    validity = der_children(items[3][1])
    not_after = der_time(*validity[1])
    subject = cn_of(items[4][1])
    spki = der_children(items[5][1])
    alg_parts = der_children(spki[0][1])
    key_oid = oid_str(alg_parts[0][1])
    detail = ""
    if key_oid == "1.2.840.113549.1.1.1":
        bits = spki[1][1][1:]
        rsa = der_children(der_read(bits, 0)[1])
        mod = rsa[0][1].lstrip(b"\x00")
        detail = str(len(mod) * 8)
    elif key_oid == "1.2.840.10045.2.1" and len(alg_parts) > 1 and alg_parts[1][0] == 0x06:
        detail = CURVES.get(oid_str(alg_parts[1][1]), oid_str(alg_parts[1][1]))
    return {"subject": subject, "issuer": issuer, "not_after": not_after,
            "key_oid": key_oid, "key_detail": detail, "sig_oid": sig_alg}


def scan_certificates(path, text, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    findings = []
    for m in PEM_CERT.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        try:
            info = parse_cert(base64.b64decode("".join(m.group(1).split())))
        except Exception:  # noqa: BLE001 - a malformed certificate is reported, never fatal
            findings.append(Finding(path, line, "certificate-unreadable", "info", "Could not parse this certificate.",
                                    "", "certificate"))
            continue
        key_name, key_q = OIDS.get(info["key_oid"], (info["key_oid"], "unknown"))
        sig_name, sig_q = OIDS.get(info["sig_oid"], (info["sig_oid"], "unknown"))
        status = ("quantum-vulnerable" if "quantum-vulnerable" in (key_q, sig_q)
                  else "post-quantum" if key_q == sig_q == "post-quantum" else "unknown")
        key_desc = f"{key_name}-{info['key_detail']}" if key_name == "RSA" and info["key_detail"] else \
            f"{key_name} {info['key_detail']}".strip()
        who = info["subject"] or "(no CN)"
        exp = info["not_after"].date().isoformat() if info["not_after"] else "unknown"
        extra = {"subject": info["subject"], "issuer": info["issuer"], "not_after": exp, "key": key_desc,
                 "signature": sig_name, "quantum_status": status}
        findings.append(Finding(path, line, "certificate-inventory", "info",
                                f"Certificate {who}: {key_desc} key, {sig_name} signature, expires {exp}, {status}.",
                                key_desc, "certificate", extra))
        if key_name == "RSA" and info["key_detail"] and int(info["key_detail"]) < 2048:
            findings.append(Finding(path, line, "short-rsa-key", "high",
                                    f"Certificate {who} has a {info['key_detail']}-bit RSA key. Use at least 3072 bits.",
                                    key_desc, "weak", {"primitive": "pke"}))
        if sig_name in WEAK_SIG:
            findings.append(Finding(path, line, "weak-certificate-signature", "high",
                                    f"Certificate {who} is signed with {sig_name}. Reissue it with SHA-256 or later.",
                                    sig_name, "weak", {"primitive": "signature"}))
        if info["not_after"] and info["not_after"] < now:
            findings.append(Finding(path, line, "expired-certificate", "medium",
                                    f"Certificate {who} expired on {exp}.", key_desc, "weak", {"primitive": "pke"}))
    return findings


# ---------------------------------------------------------------- files and output

def repo_files():
    try:
        root = subprocess.run(["git", "rev-parse", "--show-toplevel"], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()
        os.chdir(root)
        out = subprocess.run(["git", "ls-files", "-z"], check=True, stdout=subprocess.PIPE).stdout.decode()
        return [p for p in out.split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        files = []
        for d, dirs, names in os.walk("."):
            dirs[:] = [x for x in dirs if x not in (".git", "node_modules", "vendor")]
            files += [os.path.relpath(os.path.join(d, n)) for n in names]
        return files


def scan_paths(paths, now=None):
    globs = load_ignores()
    findings, scanned = [], 0
    for p in paths:
        ext = os.path.splitext(p)[1].lower()
        if ext not in SOURCE_EXT and ext not in CERT_EXT:
            continue
        if ignored(p, globs):
            continue
        try:
            if os.path.getsize(p) > MAX_BYTES:
                continue
            with open(p, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        scanned += 1
        if ext in SOURCE_EXT:
            findings += scan_source(p, text)
        if "-----BEGIN CERTIFICATE-----" in text:
            findings += scan_certificates(p, text, now)
    return findings, scanned


def esc_data(s):
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(s):
    return esc_data(s).replace(":", "%3A").replace(",", "%2C")


RULE_TITLES = {
    "broken-cipher": "Broken cipher",
    "ecb-mode": "ECB mode",
    "weak-tls": "TLS below 1.2",
    "verification-disabled": "Certificate verification off",
    "weak-hash": "Weak hash",
    "short-rsa-key": "RSA key too short",
    "insecure-random": "Non-cryptographic random for a secret",
    "weak-certificate-signature": "Weak certificate signature",
    "expired-certificate": "Expired certificate",
    "certificate-unreadable": "Unreadable certificate",
    "certificate-inventory": "Certificate",
    "quantum-vulnerable-kex": "Quantum-vulnerable key exchange",
    "quantum-vulnerable-sig": "Quantum-vulnerable signature",
    "quantum-vulnerable-pke": "Quantum-vulnerable RSA",
    "pqc-in-use": "Post-quantum algorithm",
}


def readiness(findings):
    vuln = [f for f in findings if f.kind == "quantum-vulnerable" or
            (f.kind == "certificate" and f.extra.get("quantum_status") == "quantum-vulnerable")]
    pq = [f for f in findings if f.kind == "post-quantum" or
          (f.kind == "certificate" and f.extra.get("quantum_status") == "post-quantum")]
    algs = {}
    for f in vuln:
        algs[f.algorithm] = algs.get(f.algorithm, 0) + 1
    return vuln, pq, algs


def summary_markdown(findings, scanned):
    weak = [f for f in findings if SEVERITIES[f.severity] >= 1]
    vuln, pq, algs = readiness(findings)
    certs = [f for f in findings if f.rule == "certificate-inventory"]
    lines = ["## CoreLink crypto scan", "", f"Checked {scanned} file(s).", ""]
    if weak:
        lines += [f"### Weak cryptography: {len(weak)}", "", "| Severity | Issue | Location | Fix |", "| --- | --- | --- | --- |"]
        for f in sorted(weak, key=lambda f: (-SEVERITIES[f.severity], f.path, f.line))[:150]:
            lines.append(f"| {f.severity} | {RULE_TITLES[f.rule]} ({f.algorithm}) | `{f.path}:{f.line}` | "
                         f"{f.message.replace('|', chr(92) + '|')} |")
        lines.append("")
    else:
        lines += ["No weak cryptography found.", ""]
    lines += ["### Post-quantum readiness", ""]
    if not vuln and not pq:
        lines += ["No public-key cryptography found in the scanned files.", ""]
    else:
        lines += [f"{len(vuln)} use(s) of quantum-vulnerable public-key cryptography, {len(pq)} post-quantum.", ""]
        if algs:
            lines += ["| Algorithm | Uses | Replacement |", "| --- | --- | --- |"]
            for a, n in sorted(algs.items(), key=lambda x: -x[1]):
                rep = "ML-KEM (FIPS 203)" if a in ("ECDH / X25519", "DH") else \
                    "ML-DSA / SLH-DSA (FIPS 204 / 205)" if a in ("ECDSA", "Ed25519") or "EC" in a else \
                    "ML-KEM for encryption, ML-DSA for signatures"
                lines.append(f"| {a} | {n} | {rep} |")
            lines.append("")
    if certs:
        lines += ["### Certificates in the repository", "", "| Subject | Key | Signature | Expires | Quantum status |",
                  "| --- | --- | --- | --- | --- |"]
        for f in certs[:100]:
            e = f.extra
            lines.append(f"| {e['subject'] or '(no CN)'} | {e['key']} | {e['signature']} | {e['not_after']} | {e['quantum_status']} |")
        lines.append("")
    lines += ["---", "",
              "This scan sees one repository. CoreLink Identity inventories certificates, keys and machine "
              "credentials across your organization, so you can plan the post-quantum move from one list. "
              f"[Start a free trial]({TRIAL_URL}).", ""]
    return "\n".join(lines)


def write_sarif(path, findings, fail_rank):
    results = [f for f in findings if SEVERITIES[f.severity] >= 1]
    sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
             "runs": [{"tool": {"driver": {"name": "CoreLink crypto scan", "informationUri": "https://usecorelink.com",
                                           "rules": [{"id": r, "shortDescription": {"text": t}} for r, t in RULE_TITLES.items()]}},
                       "results": [{"ruleId": f.rule,
                                    "level": "error" if fail_rank and SEVERITIES[f.severity] >= fail_rank else "warning",
                                    "message": {"text": f.message},
                                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                                                                        "region": {"startLine": f.line}}}]}
                                   for f in results]}]}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)


def cbom(findings):
    """CycloneDX 1.6 cryptography bill of materials: one component per algorithm or certificate."""
    comps = {}
    for f in findings:
        if f.kind == "certificate":
            if f.rule != "certificate-inventory":
                continue
            e = f.extra
            ref = f"crypto/certificate/{e['subject'] or 'no-cn'}@{f.path}:{f.line}"
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": e["subject"] or "certificate",
                          "cryptoProperties": {"assetType": "certificate",
                                               "certificateProperties": {"subjectName": e["subject"],
                                                                         "issuerName": e["issuer"],
                                                                         "notValidAfter": e["not_after"] + "T00:00:00Z"
                                                                         if e["not_after"] != "unknown" else None,
                                                                         "signatureAlgorithmRef": "crypto/algorithm/" + e["signature"],
                                                                         "subjectPublicKeyRef": "crypto/algorithm/" + e["key"],
                                                                         "certificateFormat": "X.509"}},
                          "evidence": {"occurrences": [{"location": f.path, "line": f.line}]},
                          "properties": [{"name": "corelink:quantum-status", "value": e["quantum_status"]}]}
            certprops = comps[ref]["cryptoProperties"]["certificateProperties"]
            if certprops["notValidAfter"] is None:
                del certprops["notValidAfter"]
            continue
        if not f.algorithm:
            continue
        ref = "crypto/algorithm/" + f.algorithm
        c = comps.get(ref)
        if not c:
            prim = f.extra.get("primitive") or "other"
            level = 0 if f.kind in ("quantum-vulnerable",) else None
            props = {"primitive": prim}
            if f.kind == "post-quantum":
                props["nistQuantumSecurityLevel"] = 3
            elif level is not None:
                props["nistQuantumSecurityLevel"] = 0
            c = {"type": "cryptographic-asset", "bom-ref": ref, "name": f.algorithm,
                 "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                 "evidence": {"occurrences": []},
                 "properties": [{"name": "corelink:status",
                                 "value": f.kind if f.kind != "weak" else f"weak ({f.severity})"}]}
            comps[ref] = c
        c["evidence"]["occurrences"].append({"location": f.path, "line": f.line})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "tools": {"components": [{"type": "application", "name": "CoreLink crypto scan",
                                                   "publisher": "Tech Blend Consulting"}]}},
            "components": list(comps.values())}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find weak cryptography and list quantum-vulnerable algorithms.")
    ap.add_argument("--fail-on", default="high", choices=["medium", "high", "critical", "none"])
    ap.add_argument("--sarif")
    ap.add_argument("--cbom", help="write a CycloneDX 1.6 CBOM to this path")
    ap.add_argument("--github", action="store_true")
    ap.add_argument("files", nargs="*")
    args = ap.parse_args(argv)

    paths = args.files or repo_files()
    findings, scanned = scan_paths(paths)
    fail_rank = SEVERITIES.get(args.fail_on, 0) if args.fail_on != "none" else 0
    failing = [f for f in findings if fail_rank and SEVERITIES[f.severity] >= fail_rank]
    vuln, pq, _ = readiness(findings)
    if args.sarif:
        write_sarif(args.sarif, findings, fail_rank)
    if args.cbom:
        with open(args.cbom, "w", encoding="utf-8") as fh:
            json.dump(cbom(findings), fh, indent=2)
    if args.github:
        for f in findings:
            if SEVERITIES[f.severity] >= 1:
                level = "error" if fail_rank and SEVERITIES[f.severity] >= fail_rank else "warning"
            elif f.kind in ("quantum-vulnerable",):
                level = "notice"
            else:
                continue
            print(f"::{level} file={esc_prop(f.path)},line={f.line},title={esc_prop(RULE_TITLES[f.rule])}::"
                  f"{esc_data(f'({f.severity}) {f.message}')}")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
                fh.write(summary_markdown(findings, scanned))
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
                weak = sum(1 for f in findings if SEVERITIES[f.severity] >= 1)
                fh.write(f"files={scanned}\nweak={weak}\nfailing={len(failing)}\n"
                         f"quantum-vulnerable={len(vuln)}\npost-quantum={len(pq)}\n")
    else:
        for f in sorted(findings, key=lambda f: (f.path, f.line)):
            print(f"{f.path}:{f.line}: {f.severity}: {RULE_TITLES[f.rule]}: {f.message}")
        print(f"Checked {scanned} file(s): {sum(1 for f in findings if SEVERITIES[f.severity] >= 1)} weak, "
              f"{len(vuln)} quantum-vulnerable, {len(pq)} post-quantum.")
        if vuln:
            print(f"Plan the post-quantum move across every repository and certificate: {TRIAL_URL}")
    return 1 if failing else 0


if __name__ == "__main__":
    raise SystemExit(main())
