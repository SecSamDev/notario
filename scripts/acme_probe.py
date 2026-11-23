#!/usr/bin/env python3
"""Negative ACME tests that real clients refuse to perform.

usage: acme_probe.py BASE_URL ROOT_CA_PEM EAB_KID EAB_HMAC [DNS_PORT]
BASE_URL is the server's HTTPS base reachable from here, e.g. https://127.0.0.1:18443.
With DNS_PORT, a tiny DNS server on 127.0.0.1:DNS_PORT answers the server's dns-01 queries
(configure acme.dns_resolvers = ["127.0.0.1:DNS_PORT"]) and a full dns-01 flow is tested.
With TEAM_KID, TEAM_HMAC and TEAM_SUFFIX in the environment (an EAB key bound to a team
whose names include *.TEAM_SUFFIX), the team limits are tested too.
Needs the `cryptography` package. Exits non-zero on the first failed expectation.
"""
import os
import base64
import hashlib
import hmac
import json
import socket
import ssl
import struct
import threading
import time
import sys
import urllib.error
import urllib.parse
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

BASE, ROOT, KID, HMAC_KEY = sys.argv[1:5]
DNS_PORT = int(sys.argv[5]) if len(sys.argv) > 5 else None
CTX = ssl.create_default_context(cafile=ROOT)


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def local(url: str) -> str:
    """Directory URLs use the configured hostname; send them to BASE instead."""
    p = urllib.parse.urlsplit(url)
    return BASE.rstrip("/") + p.path


def http(method, url, body=None):
    req = urllib.request.Request(local(url), data=body, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/jose+json")
    try:
        with urllib.request.urlopen(req, context=CTX) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


class Key:
    def __init__(self):
        self.k = ec.generate_private_key(ec.SECP256R1())
        n = self.k.public_key().public_numbers()
        self.jwk = {"kty": "EC", "crv": "P-256", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}

    def sign(self, data: bytes) -> bytes:
        r, s = decode_dss_signature(self.k.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


_, _, d = http("GET", BASE + "/acme/directory")
DIR = json.loads(d)


def nonce():
    _, h, _ = http("HEAD", DIR["newNonce"])
    return h["Replay-Nonce"]


def post(url, payload, key, kid=None, nonce_value=None, signer=None):
    prot = {"alg": "ES256", "nonce": nonce_value or nonce(), "url": url}
    if kid:
        prot["kid"] = kid
    else:
        prot["jwk"] = key.jwk
    p64 = b64(json.dumps(prot).encode())
    pl64 = "" if payload is None else b64(json.dumps(payload).encode())
    sig = (signer or key).sign(f"{p64}.{pl64}".encode())
    body = json.dumps({"protected": p64, "payload": pl64, "signature": b64(sig)}).encode()
    status, headers, raw = http("POST", url, body)
    try:
        return status, headers, json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return status, headers, raw


def eab(key, hmac_key=HMAC_KEY, kid=None):
    prot = b64(json.dumps({"alg": "HS256", "kid": kid or KID, "url": DIR["newAccount"]}).encode())
    pl = b64(json.dumps(key.jwk).encode())
    mac = hmac.new(base64.urlsafe_b64decode(hmac_key + "=" * (-len(hmac_key) % 4)), f"{prot}.{pl}".encode(), hashlib.sha256).digest()
    return {"protected": prot, "payload": pl, "signature": b64(mac)}


failures = 0


def expect(name, cond, detail=""):
    global failures
    print(("\033[32mPASS\033[0m " if cond else "\033[31mFAIL\033[0m ") + name + ("" if cond else f"  ({detail})"))
    failures += 0 if cond else 1


def err_type(body):
    return body.get("type", "") if isinstance(body, dict) else ""


k = Key()
s, _, b = post(DIR["newAccount"], {"termsOfServiceAgreed": True}, k)
expect("newAccount without EAB → externalAccountRequired", s in (400, 401, 403) and err_type(b).endswith("externalAccountRequired"), b)

s, _, b = post(DIR["newAccount"], {"termsOfServiceAgreed": True, "externalAccountBinding": eab(k, b64(b"wrong-key-wrong-key-wrong-key-00"))}, k)
expect("newAccount with a wrong EAB HMAC → unauthorized", s in (401, 403) and err_type(b).endswith("unauthorized"), b)

s, _, b = post(DIR["newAccount"], {"termsOfServiceAgreed": True}, k, nonce_value="bogus-nonce")
expect("bad nonce → badNonce", s == 400 and err_type(b).endswith("badNonce"), b)

other = Key()
s, _, b = post(DIR["newAccount"], {"termsOfServiceAgreed": True, "externalAccountBinding": eab(k)}, k, signer=other)
expect("signature from a different key → rejected", s >= 400, b)

s, h, b = post(DIR["newAccount"], {"termsOfServiceAgreed": True, "contact": ["mailto:probe@homelab.lan"], "externalAccountBinding": eab(k)}, k)
expect("newAccount with valid EAB → 201", s == 201 and "Location" in h, (s, b))
kid = h.get("Location")

s, h2, b = post(DIR["newAccount"], {"onlyReturnExisting": True}, k)
expect("onlyReturnExisting returns the same account", s == 200 and h2.get("Location") == kid, (s, b))

for ident, why in [({"type": "dns", "value": "evil.example.com"}, "outside allowed suffixes"),
                   ({"type": "ip", "value": "8.8.8.8"}, "public IP"),
                   ({"type": "dns", "value": "bad..lan"}, "malformed name")]:
    s, _, b = post(DIR["newOrder"], {"identifiers": [ident]}, k, kid=kid)
    expect(f"newOrder {ident['value']} ({why}) → rejectedIdentifier", s == 400 and err_type(b).endswith("rejectedIdentifier"), b)

s, h, order = post(DIR["newOrder"], {"identifiers": [{"type": "dns", "value": "*.apps.lan"}]}, k, kid=kid)
expect("wildcard order created", s == 201, order)
s, _, az = post(order["authorizations"][0], None, k, kid=kid)
expect("wildcard authorization offers only dns-01", s == 200 and [c["type"] for c in az["challenges"]] == ["dns-01"] and az.get("wildcard") is True, az)

s, _, b = post(order["finalize"], {"csr": "AAAA"}, k, kid=kid)
expect("finalize before authorization → orderNotReady", s == 403 and err_type(b).endswith("orderNotReady"), b)

intruder = Key()
s, h, _ = post(DIR["newAccount"], {"termsOfServiceAgreed": True, "externalAccountBinding": eab(intruder)}, intruder)
s, _, b = post(kid, None, intruder, kid=kid, signer=intruder)
expect("using another account's kid with your own key → rejected", s >= 400, b)
s, _, b = post(order["authorizations"][0], None, intruder, kid=h["Location"])
expect("reading another account's authorization → unauthorized", s == 403 and err_type(b).endswith("unauthorized"), b)

s, _, b = post(kid, {"status": "deactivated"}, k, kid=kid)
expect("account deactivation", s == 200 and b.get("status") == "deactivated", b)
s, _, b = post(DIR["newOrder"], {"identifiers": [{"type": "dns", "value": "x.lan"}]}, k, kid=kid)
expect("deactivated account cannot order", s == 403, b)

# ---------------------------------------------------------------- team-bound accounts
TEAM_KID, TEAM_HMAC, TEAM_SUFFIX = (os.environ.get(k) for k in ("TEAM_KID", "TEAM_HMAC", "TEAM_SUFFIX"))
if TEAM_KID and TEAM_HMAC and TEAM_SUFFIX:
    kt = Key()
    s, h, b = post(DIR["newAccount"], {"termsOfServiceAgreed": True, "externalAccountBinding": eab(kt, TEAM_HMAC, TEAM_KID)}, kt)
    expect("team EAB key: account registered", s == 201, (s, b))
    tkid = h.get("Location")
    for value, why in [("evil.localhost", "allowed suffix, outside the team"), ("*.localhost", "wildcard wider than the team")]:
        s, _, b = post(DIR["newOrder"], {"identifiers": [{"type": "dns", "value": value}]}, kt, kid=tkid)
        expect(f"team account: newOrder {value} ({why}) → rejectedIdentifier", s == 400 and err_type(b).endswith("rejectedIdentifier"), b)
    s, _, b = post(DIR["newOrder"], {"identifiers": [{"type": "dns", "value": f"probe.{TEAM_SUFFIX}"}, {"type": "dns", "value": "x.lan"}]}, kt, kid=tkid)
    expect("team account: one identifier outside the team refuses the order", s == 400 and err_type(b).endswith("rejectedIdentifier"), b)
    for value in [f"probe.{TEAM_SUFFIX}", f"*.{TEAM_SUFFIX}"]:
        s, _, b = post(DIR["newOrder"], {"identifiers": [{"type": "dns", "value": value}]}, kt, kid=tkid)
        expect(f"team account: newOrder {value} (inside the team) → 201", s == 201, b)

# ---------------------------------------------------------------- dns-01, end to end
TXT = {}  # name (lowercase, no trailing dot) -> [values]


def dns_server(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    while True:
        data, addr = sock.recvfrom(4096)
        try:
            qid = data[:2]
            i, labels = 12, []
            while data[i]:
                labels.append(data[i + 1:i + 1 + data[i]].decode().lower())
                i += 1 + data[i]
            qtype = struct.unpack(">H", data[i + 1:i + 3])[0]
            question = data[12:i + 5]
            name = ".".join(labels)
            answers = TXT.get(name, []) if qtype == 16 else []
            rcode = 0 if name in TXT else 3
            resp = qid + struct.pack(">HHHHH", 0x8400 | rcode, 1, len(answers), 0, 0) + question
            for v in answers:
                rd = bytes([len(v)]) + v.encode()
                resp += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 0, len(rd)) + rd
            sock.sendto(resp, addr)
        except Exception as e:  # keep serving
            print("dns server error:", e)


def wait_valid(url, key, kid, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        s, _, b = post(url, None, key, kid=kid)
        if b.get("status") in ("valid", "invalid"):
            return b
        time.sleep(1)
    return b


if DNS_PORT:
    threading.Thread(target=dns_server, args=(DNS_PORT,), daemon=True).start()
    k3 = Key()
    s, h, _ = post(DIR["newAccount"], {"termsOfServiceAgreed": True, "externalAccountBinding": eab(k3)}, k3)
    kid3 = h["Location"]
    thumb = b64(hashlib.sha256(json.dumps({"crv": "P-256", "kty": "EC", "x": k3.jwk["x"], "y": k3.jwk["y"]}, separators=(",", ":")).encode()).digest())
    s, _, order = post(DIR["newOrder"], {"identifiers": [{"type": "dns", "value": "*.wild.lan"}, {"type": "dns", "value": "wild.lan"}]}, k3, kid=kid3)
    expect("dns-01: order for *.wild.lan + wild.lan", s == 201, order)
    for az_url in order["authorizations"]:
        _, _, az = post(az_url, None, k3, kid=kid3)
        ch = next(c for c in az["challenges"] if c["type"] == "dns-01")
        TXT.setdefault("_acme-challenge.wild.lan", []).append(b64(hashlib.sha256(f"{ch['token']}.{thumb}".encode()).digest()))
        post(ch["url"], {}, k3, kid=kid3)
    results = [wait_valid(u, k3, kid3) for u in order["authorizations"]]
    expect("dns-01: both authorizations valid", all(r.get("status") == "valid" for r in results), results)

    def csr_for(names):
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
               .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
               .sign(key, hashes.SHA256()))
        return b64(csr.public_bytes(serialization.Encoding.DER))

    s, _, b = post(order["finalize"], {"csr": csr_for(["wild.lan", "*.wild.lan", "extra.lan"])}, k3, kid=kid3)
    expect("finalize with an extra name → badCSR", s == 400 and err_type(b).endswith("badCSR"), b)
    s, _, b = post(order["finalize"], {"csr": csr_for(["wild.lan", "*.wild.lan"])}, k3, kid=kid3)
    expect("finalize → valid order with certificate URL", s == 200 and b.get("status") == "valid" and "certificate" in b, b)
    s, h, pem = post(b["certificate"], None, k3, kid=kid3)
    pem = pem if isinstance(pem, bytes) else json.dumps(pem).encode()
    cert = x509.load_pem_x509_certificates(pem)
    sans = cert[0].extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    expect("certificate download: chain of 2 with the wildcard SAN", len(cert) == 2 and sorted(sans) == ["*.wild.lan", "wild.lan"], sans)

sys.exit(1 if failures else 0)
