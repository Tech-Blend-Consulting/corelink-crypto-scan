import datetime
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import crypto_scan as cs  # noqa: E402

FIX = os.path.join(HERE, "fixtures")


def rules(findings, min_sev=0):
    return sorted((f.rule, f.line) for f in findings if cs.SEVERITIES[f.severity] >= min_sev)


class SourceRules(unittest.TestCase):
    def test_python_weak(self):
        src = "\n".join([
            "from Crypto.Cipher import DES, AES",
            "c = DES.new(key, DES.MODE_ECB)",
            "h = hashlib.md5(data).hexdigest()",
            "requests.get(url, verify=False)",
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)",
            "token = ''.join(random.choice(alphabet) for _ in range(32))",
            "key = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
        ])
        got = rules(cs.scan_source("a.py", src), 1)
        self.assertIn(("broken-cipher", 2), got)
        self.assertIn(("ecb-mode", 2), got)
        self.assertIn(("weak-hash", 3), got)
        self.assertIn(("verification-disabled", 4), got)
        self.assertIn(("weak-tls", 5), got)
        self.assertIn(("insecure-random", 6), got)
        self.assertIn(("short-rsa-key", 7), got)

    def test_python_good_is_quiet(self):
        src = "\n".join([
            "key = AESGCM.generate_key(bit_length=256)",
            "token = secrets.token_urlsafe(32)",
            "h = hashlib.sha256(data).hexdigest()",
            "ctx = ssl.create_default_context()",
            "key = rsa.generate_private_key(public_exponent=65537, key_size=3072)",
            "x = random.choice(colors)  # pick a colour for the chart",
        ])
        self.assertEqual(rules(cs.scan_source("a.py", src), 1), [])

    def test_go(self):
        src = "\n".join([
            "cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}",
            "k, _ := rsa.GenerateKey(rand.Reader, 1024)",
            "priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)",
            "sum := sha1.Sum(b)",
        ])
        f = cs.scan_source("main.go", src)
        got = rules(f, 1)
        self.assertIn(("verification-disabled", 1), got)
        self.assertIn(("weak-tls", 1), got)
        self.assertIn(("short-rsa-key", 2), got)
        self.assertIn(("weak-hash", 4), got)
        self.assertIn(("quantum-vulnerable-sig", 3), [(x.rule, x.line) for x in f])

    def test_node_and_jwt(self):
        src = "\n".join([
            "const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
            "const ecdh = crypto.createECDH('prime256v1');",
            "jwt.sign(payload, key, { algorithm: 'RS256' });",
            "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
            "const c = crypto.createCipheriv('aes-256-ecb', key, null);",
        ])
        f = cs.scan_source("a.js", src)
        kinds = [(x.rule, x.line) for x in f]
        self.assertIn(("quantum-vulnerable-pke", 1), kinds)
        self.assertIn(("quantum-vulnerable-kex", 2), kinds)
        self.assertIn(("quantum-vulnerable-pke", 3), kinds)
        self.assertIn(("verification-disabled", 4), kinds)
        self.assertIn(("ecb-mode", 5), kinds)
        self.assertNotIn(("short-rsa-key", 1), kinds)

    def test_java_and_csharp(self):
        src = "\n".join([
            'Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");',
            'Cipher d = Cipher.getInstance("AES/ECB/PKCS5Padding");',
            'MessageDigest md = MessageDigest.getInstance("MD5");',
            'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");',
            "var e = new ECDiffieHellmanCng();",
        ])
        kinds = [(x.rule, x.line) for x in cs.scan_source("A.java", src)]
        self.assertIn(("broken-cipher", 1), kinds)
        self.assertIn(("ecb-mode", 2), kinds)
        self.assertIn(("weak-hash", 3), kinds)
        self.assertIn(("quantum-vulnerable-pke", 4), kinds)
        self.assertIn(("quantum-vulnerable-kex", 5), kinds)

    def test_pqc_detected(self):
        src = "\n".join([
            "from pqcrypto.kem.ml_kem_768 import generate_keypair",
            "cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}",
        ])
        f = cs.scan_source("pq.py", src)
        self.assertEqual([x.rule for x in f if x.kind == "post-quantum"], ["pqc-in-use", "pqc-in-use"])

    def test_comments_and_allow_marker(self):
        src = "\n".join([
            "# hashlib.md5 is not used here",
            "h = hashlib.md5(data)  # corelink-crypto:allow cache key only",
        ])
        self.assertEqual(cs.scan_source("a.py", src), [])


class Hmac(unittest.TestCase):
    def test_hmac_sha1_not_flagged(self):
        self.assertEqual(rules(cs.scan_source("w.go", "mac := hmac.New(sha1.New, secret)\n"), 1), [])


class RandomNoise(unittest.TestCase):
    def test_llm_tokens_and_ui_ids_not_flagged(self):
        src = "\n".join([
            "user_tokens = list(np.random.randint(500, 1000, size=20))",
            "const nonce = String(Math.random());",
            "id: `secret-${Math.random().toString(36).slice(2, 8)}`, // storybook",
            "max_tokens = random.randint(10, 100)",
        ])
        self.assertEqual(rules(cs.scan_source("a.ts", src), 1), [])

    def test_bare_token_is_a_warning(self):
        f = cs.scan_source("a.js", "const token = Math.random().toString(36).slice(2);")
        self.assertEqual([(x.rule, x.severity) for x in f], [("insecure-random", "medium")])

    def test_api_key_from_math_random_flagged(self):
        src = "const apiKey = Array.from({length: 32}, () => Math.random().toString(36)[2]).join('');"
        self.assertEqual(rules(cs.scan_source("a.js", src), 1), [("insecure-random", 1)])


class Loopback(unittest.TestCase):
    def test_loopback_verify_off_is_a_warning(self):
        src = "# plain HTTP to loopback\nclient = httpx.Client(base_url='http://127.0.0.1:8080', verify=False)\n"
        f = cs.scan_source("a.py", src)
        self.assertEqual([(x.rule, x.severity) for x in f], [("verification-disabled", "medium")])


class GoRandom(unittest.TestCase):
    def test_crypto_rand_read_is_fine(self):
        src = 'import "crypto/rand"\n\nfunc t() { token := make([]byte, 32); rand.Read(token) }\n'
        self.assertEqual(rules(cs.scan_source("t.go", src), 1), [])

    def test_math_rand_read_for_token(self):
        src = 'import "math/rand"\n\nfunc t() { token := make([]byte, 32); rand.Read(token) }\n'
        self.assertEqual(rules(cs.scan_source("t.go", src), 1), [("insecure-random", 3)])

    def test_nolint_gosec_suppresses(self):
        src = "cfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // inventory scan\n"
        self.assertEqual(cs.scan_source("t.go", src), [])


class Certificates(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(FIX, name), encoding="utf-8") as fh:
            return fh.read()

    def test_weak_cert(self):
        later = datetime.datetime(2031, 1, 1, tzinfo=datetime.timezone.utc)
        f = cs.scan_certificates("legacy.pem", self.read("rsa1024-sha1.pem"), now=later)
        r = sorted(x.rule for x in f)
        self.assertEqual(r, ["certificate-inventory", "expired-certificate", "short-rsa-key", "weak-certificate-signature"])
        inv = [x for x in f if x.rule == "certificate-inventory"][0]
        self.assertEqual(inv.extra["key"], "RSA-1024")
        self.assertEqual(inv.extra["quantum_status"], "quantum-vulnerable")
        self.assertEqual(inv.extra["subject"], "legacy.demo.invalid")

    def test_ec_and_rsa3072(self):
        now = datetime.datetime(2026, 12, 14, tzinfo=datetime.timezone.utc)
        ec = cs.scan_certificates("ec.pem", self.read("ec256.pem"), now=now)
        self.assertEqual([x.rule for x in ec], ["certificate-inventory"])
        self.assertEqual(ec[0].extra["key"], "EC P-256")
        self.assertEqual(ec[0].extra["signature"], "SHA256withECDSA")
        rsa = cs.scan_certificates("rsa.pem", self.read("rsa3072.pem"), now=now)
        self.assertEqual([x.rule for x in rsa], ["certificate-inventory"])
        self.assertEqual(rsa[0].extra["key"], "RSA-3072")

    def test_pq_oids(self):
        self.assertEqual(cs.OIDS["2.16.840.1.101.3.4.3.18"], ("ML-DSA-65", "post-quantum"))
        self.assertEqual(cs.OIDS["2.16.840.1.101.3.4.3.20"][1], "post-quantum")
        self.assertEqual(cs.OIDS["1.2.840.10045.2.1"][1], "quantum-vulnerable")

    def test_garbage_cert_is_not_fatal(self):
        f = cs.scan_certificates("bad.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
        self.assertEqual([x.rule for x in f], ["certificate-unreadable"])
        self.assertEqual(cs.cbom(f)["components"], [])


class Outputs(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.old = os.getcwd()
        os.chdir(self.dir)
        with open("app.py", "w") as fh:
            fh.write("c = DES.new(key, DES.MODE_CBC)\nk = ec.generate_private_key(ec.SECP256R1())\n")
        with open("cert.pem", "w") as fh, open(os.path.join(FIX, "ec256.pem")) as src:
            fh.write(src.read())
        with open("node_modules_x.py", "w") as fh:
            fh.write("")

    def tearDown(self):
        os.chdir(self.old)

    def test_exit_code_and_cbom(self):
        self.assertEqual(cs.main(["--fail-on", "high", "--cbom", "cbom.json", "app.py", "cert.pem"]), 1)
        self.assertEqual(cs.main(["--fail-on", "none", "app.py"]), 0)
        with open("cbom.json") as fh:
            bom = json.load(fh)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        names = {c["name"]: c for c in bom["components"]}
        self.assertIn("DES", names)
        self.assertIn("ECDSA", names)
        self.assertIn("api.demo.invalid", names)
        self.assertEqual(names["ECDSA"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 0)
        self.assertEqual(names["api.demo.invalid"]["cryptoProperties"]["assetType"], "certificate")

    def test_ignore_file(self):
        with open(cs.IGNORE_FILE, "w") as fh:
            fh.write("# demo\napp.py\n")
        findings, scanned = cs.scan_paths(["app.py", "cert.pem"])
        self.assertEqual(scanned, 1)
        self.assertTrue(all(f.path == "cert.pem" for f in findings))
        os.remove(cs.IGNORE_FILE)

    def test_vendor_dirs_skipped(self):
        os.makedirs("node_modules/lib", exist_ok=True)
        with open("node_modules/lib/x.js", "w") as fh:
            fh.write("crypto.createHash('md5')\n")
        findings, scanned = cs.scan_paths(["node_modules/lib/x.js"])
        self.assertEqual((findings, scanned), ([], 0))

    def test_summary_mentions_replacements(self):
        findings, scanned = cs.scan_paths(["app.py", "cert.pem"])
        md = cs.summary_markdown(findings, scanned)
        self.assertIn("Post-quantum readiness", md)
        self.assertIn("ML-DSA", md)
        self.assertIn("api.demo.invalid", md)


if __name__ == "__main__":
    unittest.main()
