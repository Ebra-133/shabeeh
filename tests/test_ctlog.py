import base64
import unittest
from datetime import datetime, timedelta, timezone

from shabeeh.ctlog import choose_logs, domains_from_leaf, san_dns_names

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    HAVE_CRYPTO = True
except ImportError:  # the tool itself does not need it; only these tests do
    HAVE_CRYPTO = False


def make_cert(names, critical=False):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName(n) for n in names]), critical=critical)
            .sign(key, hashes.SHA256()))


def make_leaf(der: bytes, precert: bool = False) -> str:
    head = b"\x00\x00" + (1234567890).to_bytes(8, "big")
    if precert:
        body = (1).to_bytes(2, "big") + b"\x11" * 32 + len(der).to_bytes(3, "big") + der
    else:
        body = (0).to_bytes(2, "big") + len(der).to_bytes(3, "big") + der
    return base64.b64encode(head + body + b"\x00\x00").decode()


@unittest.skipUnless(HAVE_CRYPTO, "pip install cryptography to run these tests")
class TestCertificateParsing(unittest.TestCase):
    def test_san_from_certificate(self):
        cert = make_cert(["paypa1.com", "*.paypa1.com", "login.paypa1.com"])
        der = cert.public_bytes(serialization.Encoding.DER)
        self.assertEqual(san_dns_names(der),
                         ["paypa1.com", "*.paypa1.com", "login.paypa1.com"])

    def test_critical_san(self):
        cert = make_cert(["example.com"], critical=True)
        der = cert.public_bytes(serialization.Encoding.DER)
        self.assertEqual(san_dns_names(der), ["example.com"])

    def test_x509_leaf(self):
        der = make_cert(["absher-login.com", "*.absher-login.com"]).public_bytes(
            serialization.Encoding.DER)
        self.assertEqual(domains_from_leaf(make_leaf(der)), ["absher-login.com"])

    def test_precert_leaf_uses_tbs(self):
        tbs = make_cert(["xn--pple-43d.com"]).tbs_certificate_bytes
        self.assertEqual(domains_from_leaf(make_leaf(tbs, precert=True)),
                         ["xn--pple-43d.com"])

    def test_many_names_long_length(self):
        names = [f"host{i}.example-long-domain-name.com" for i in range(40)]
        der = make_cert(names).public_bytes(serialization.Encoding.DER)
        self.assertEqual(len(san_dns_names(der)), 40)


class TestRobustness(unittest.TestCase):
    def test_garbage_input(self):
        self.assertEqual(domains_from_leaf("not base64!!"), [])
        self.assertEqual(domains_from_leaf(base64.b64encode(b"\x00" * 5).decode()), [])
        self.assertEqual(san_dns_names(b"\x06\x03\x55\x1d\x11\xff"), [])


class TestLogSelection(unittest.TestCase):
    def test_choose_logs(self):
        now = datetime(2026, 11, 27, tzinfo=timezone.utc)

        def log(name, state, start, end):
            return {"description": name, "url": f"https://ct.example/{name}",
                    "state": {state: {}},
                    "temporal_interval": {"start_inclusive": start,
                                          "end_exclusive": end}}
        log_list = {"operators": [
            {"name": "A", "logs": [
                log("expired", "usable", "2025-01-01T00:00:00Z", "2025-07-01T00:00:00Z"),
                log("current", "usable", "2026-07-01T00:00:00Z", "2027-01-01T00:00:00Z"),
                log("next", "usable", "2027-01-01T00:00:00Z", "2027-07-01T00:00:00Z"),
                log("retired", "retired", "2026-07-01T00:00:00Z", "2027-01-01T00:00:00Z"),
                log("far-future", "usable", "2029-01-01T00:00:00Z", "2029-07-01T00:00:00Z"),
            ]},
            {"name": "B", "logs": [
                log("b-current", "usable", "2026-07-01T00:00:00Z", "2027-01-01T00:00:00Z"),
            ]},
        ]}
        names = [l["name"] for l in choose_logs(log_list, now=now)]
        self.assertEqual(set(names), {"current", "next", "b-current"})
        self.assertTrue(all(l["url"].endswith("/") for l in choose_logs(log_list, now=now)))


if __name__ == "__main__":
    unittest.main()
