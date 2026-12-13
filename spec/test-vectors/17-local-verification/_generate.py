# Licensed to Sigill under the Apache License, Version 2.0.
# SPDX-License-Identifier: Apache-2.0
"""Generator for the Agent Local Verification v1 vectors (spec/agent-local-verification-v1.md).

Unlike the stub-signed vectors, these carry REAL signatures: JWS over a throwaway test PKI and RFC 3161 tokens
from a throwaway test TSA. The private keys are generated here and discarded, so a new run produces new, equally
valid files — the committed files are NOT byte-reproducible and CI does not regenerate them. Expected results are
declared here, never derived from a verifier.

    pip install -e ".[dev]"
    python spec/test-vectors/17-local-verification/_generate.py
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import jcs
from asn1crypto import algos, cms, core, tsp
from asn1crypto import x509 as a_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from sigill_sdk import (
    AgentRunObject,
    ControlEvaluation,
    ControlEvaluationRequest,
    ControlResult,
    AgentConfiguration,
    AgentControlSet,
    AgentDefinition,
    AgentRun,
    AgentTimestampPolicy,
    SigillClient,
)

HERE = Path(__file__).parent
BY_URI_HASH = "http://uri.etsi.org/19182/ObjectIdByURIHash"
AT = "2026-12-13T12:00:00Z"  # the verification time of every case
T0 = datetime(2026, 11, 2, 10, 0, tzinfo=timezone.utc)  # when the evidence was sealed
DER = serialization.Encoding.DER


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


# ── A throwaway PKI ─────────────────────────────────────────────────────────

def name(cn: str, org_id: bool = False) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, "NO"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ACME AS")]
    if org_id:  # organizationIdentifier, as an organisation's seal certificate carries it
        attrs.append(x509.NameAttribute(ObjectIdentifier("2.5.4.97"), "NTRNO-999999999"))
    return x509.Name(attrs + [x509.NameAttribute(NameOID.COMMON_NAME, cn)])


_serial = [1000]


def issue(subject: x509.Name, key, issuer=None, *, ca: bool = False, path_len=None,
          start=datetime(2026, 1, 1, tzinfo=timezone.utc), end=datetime(2028, 1, 1, tzinfo=timezone.utc),
          eku=None, eku_critical: bool = True, key_usage=None, sig_hash=None, extra=(), rsa_padding=None):
    """issuer = (certificate, key), or None for a self-signed certificate. key_usage: the nine KeyUsage flags."""
    _serial[0] += 1
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer[0].subject if issuer else subject)
         .public_key(key.public_key()).serial_number(_serial[0]).not_valid_before(start).not_valid_after(end)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=path_len if ca else None), critical=True))
    if ca:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    if key_usage:
        b = b.add_extension(x509.KeyUsage(*key_usage), critical=True)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=eku_critical)
    for extension, critical in extra:
        b = b.add_extension(extension, critical=critical)
    more = {"rsa_padding": rsa_padding} if rsa_padding else {}
    return b.sign(issuer[1] if issuer else key, sig_hash or hashes.SHA256(), **more)


def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | len(n.to_bytes((n.bit_length() + 7) // 8, "big"))])
                           + n.to_bytes((n.bit_length() + 7) // 8, "big")) + content


def recraft(cert, issuer_key, edit=None, swap=None):
    """The certificate with its to-be-signed part changed and signed again: shapes the builder will not write.
    edit: a function on the parsed part. swap: (old bytes, new bytes of the same length) replaced in its encoding."""
    c = a_x509.Certificate.load(cert.public_bytes(DER))
    tbs = c["tbs_certificate"]
    if edit:
        edit(tbs)
        tbs_der = tbs.dump(force=True)
    else:
        assert len(swap[0]) == len(swap[1]) and tbs.dump().count(swap[0]) == 1
        tbs_der = tbs.dump().replace(swap[0], swap[1])
    signature = issuer_key.sign(tbs_der, padding.PKCS1v15(), hashes.SHA256())
    return x509.load_der_x509_certificate(
        _der(0x30, tbs_der + c["signature_algorithm"].dump() + _der(0x03, b"\x00" + signature)))


def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pem(*certs) -> str:
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs)


K = {n: rsa_key() for n in ("root", "ca", "seal", "expired", "other_root", "other", "self", "tsa_root", "tsa",
                            "qtsa_root", "qtsa", "bad_tsa", "loose_tsa", "enc", "tsa_signer", "sha224", "future", "fake",
                            "fake_tsa", "amp", "old_tsa", "mapped_ca", "mapped", "pss_ok", "pss_salt", "p224_leaf", "t61",
                            "twice", "mixed")}
K["p224_ca"] = ec.generate_private_key(ec.SECP224R1())
K["seal_ec"] = ec.generate_private_key(ec.SECP256R1())
K["small"] = rsa.generate_private_key(public_exponent=65537, key_size=1024)
ROOT = issue(name("Local Verification Test Root CA"), K["root"], ca=True, path_len=1)
CA = issue(name("Local Verification Test Issuing CA"), K["ca"], (ROOT, K["root"]), ca=True, path_len=0)
SEAL = issue(name("ACME AS Seal", org_id=True), K["seal"], (CA, K["ca"]))
SEAL_EC = issue(name("ACME AS Seal (EC)", org_id=True), K["seal_ec"], (CA, K["ca"]))
EXPIRED = issue(name("ACME AS Seal (expired)", org_id=True), K["expired"], (CA, K["ca"]),
                start=datetime(2026, 1, 1, tzinfo=timezone.utc), end=datetime(2026, 12, 1, tzinfo=timezone.utc))
OTHER_ROOT = issue(name("Unlisted Root CA"), K["other_root"], ca=True)
OTHER = issue(name("Unlisted Seal"), K["other"], (OTHER_ROOT, K["other_root"]))
SELF = issue(name("Self-signed Seal"), K["self"])
TS = [ExtendedKeyUsageOID.TIME_STAMPING]
TSA_ROOT = issue(name("Local Verification Test TSA Root"), K["tsa_root"], ca=True)
TSA = issue(name("Local Verification Test TSA"), K["tsa"], (TSA_ROOT, K["tsa_root"]), eku=TS)
QTSA_ROOT = issue(name("Local Verification Test Qualified TSA Root"), K["qtsa_root"], ca=True)
QTSA = issue(name("Local Verification Test Qualified TSA"), K["qtsa"], (QTSA_ROOT, K["qtsa_root"]), eku=TS)
BAD_TSA = issue(name("TSA with a second purpose"), K["bad_tsa"], (TSA_ROOT, K["tsa_root"]),
                eku=TS + [ExtendedKeyUsageOID.CLIENT_AUTH])
LOOSE_TSA = issue(name("TSA with a non-critical EKU"), K["loose_tsa"], (TSA_ROOT, K["tsa_root"]), eku=TS,
                  eku_critical=False)
SMALL = issue(name("Seal with a 1024-bit key"), K["small"], (CA, K["ca"]))
ENC = issue(name("Key for encryption only"), K["enc"], (CA, K["ca"]),
            key_usage=(False, False, True, False, False, False, False, False, False))  # keyEncipherment
TSA_SIGNER = issue(name("A TSA certificate under the signer anchor"), K["tsa_signer"], (CA, K["ca"]), eku=TS)
SHA224 = issue(name("Seal signed with SHA-224"), K["sha224"], (CA, K["ca"]), sig_hash=hashes.SHA224())
FUTURE = issue(name("ACME AS Seal (not yet valid)", org_id=True), K["future"], (CA, K["ca"]),
               start=datetime(2027, 6, 1, tzinfo=timezone.utc), end=datetime(2028, 1, 1, tzinfo=timezone.utc))
FAKE = issue(name("ACME AS Seal", org_id=True), K["fake"])  # anyone can make a certificate with this name
FAKE_TSA = issue(name("Local Verification Test TSA"), K["fake_tsa"], eku=TS)  # and a TSA of their own
AMP = issue(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "NO"),
                       x509.NameAttribute(NameOID.ORGANIZATION_NAME, "R&D, ACME AS"),
                       x509.NameAttribute(NameOID.COMMON_NAME, "#1 Seal")]), K["amp"], (CA, K["ca"]))
MAPPED_CA = issue(name("CA with policy mappings"), K["mapped_ca"], (ROOT, K["root"]), ca=True, path_len=0, extra=[
    (x509.UnrecognizedExtension(ObjectIdentifier("2.5.29.33"), bytes.fromhex("300e300c06042a03040506042a030406")), False)])
MAPPED = issue(name("Seal under a CA with policy mappings"), K["mapped"], (MAPPED_CA, K["mapped_ca"]))
PSS_OK = issue(name("Seal certified with RSASSA-PSS"), K["pss_ok"], (CA, K["ca"]),
               rsa_padding=padding.PSS(padding.MGF1(hashes.SHA256()), 32))
PSS_SALT = issue(name("Seal certified with RSASSA-PSS, salt 20"), K["pss_salt"], (CA, K["ca"]),
                 rsa_padding=padding.PSS(padding.MGF1(hashes.SHA256()), 20))
P224_CA = issue(name("CA with a P-224 key"), K["p224_ca"], (ROOT, K["root"]), ca=True, path_len=0)
P224_LEAF = issue(name("Seal under a CA with a P-224 key"), K["p224_leaf"], (P224_CA, K["p224_ca"]))


def _twice(tbs) -> None:  # the same extension two times (RFC 5280 §4.2 forbids it)
    usage = a_x509.Extension({"extn_id": "key_usage", "critical": True, "extn_value": a_x509.KeyUsage({"digital_signature"})})
    tbs["extensions"] = a_x509.Extensions(list(tbs["extensions"]) + [usage, usage])


# The organisation as a T61String holding Latin-1 octets, as older certificates do: ten octets either way.
_OLD = "Åse & Sønn".encode("latin-1")
T61 = recraft(issue(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "NO"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "X" * 10),
                               x509.NameAttribute(NameOID.COMMON_NAME, "Seal with an old name")]), K["t61"], (CA, K["ca"])),
              K["ca"], swap=(b"\x0c\x0a" + b"X" * 10, b"\x14\x0a" + _OLD))
TWICE = recraft(issue(name("Seal with a repeated extension"), K["twice"], (CA, K["ca"])), K["ca"], _twice)
MIXED = recraft(issue(name("Seal whose certificate names two algorithms"), K["mixed"], (CA, K["ca"])), K["ca"],
                lambda tbs: tbs.__setitem__("signature", {"algorithm": "sha384_rsa"}))
OLD_TSA = issue(name("TSA whose certificate has expired"), K["old_tsa"], (TSA_ROOT, K["tsa_root"]), eku=TS,
                start=datetime(2026, 1, 1, tzinfo=timezone.utc), end=datetime(2026, 12, 1, tzinfo=timezone.utc))


# ── RFC 3161 tokens ─────────────────────────────────────────────────────────

def token(target: bytes, tsa=None, tsa_key=None, chain=(), *, gen_time: datetime = T0, ess: str = "v2",
          twice: str = "", signers: int = 1, sig_hash: str = "sha256", pss: str = "") -> bytes:
    """A TimeStampToken whose imprint is SHA-256(target). ess: v2 (RFC 5816) | v1 (RFC 3161) | none.
    twice: an attribute type to repeat. signers: number of SignerInfos. sig_hash: the signature's hash.
    pss: sign with RSASSA-PSS (SHA-256, salt 32) and MGF1 over this hash, "" for PKCS#1 v1.5."""
    tsa, tsa_key = tsa or TSA, tsa_key or K["tsa"]
    tsa_der = tsa.public_bytes(DER)
    a_cert = a_x509.Certificate.load(tsa_der)
    tst = tsp.TSTInfo({
        "version": "v1", "policy": "1.3.6.1.4.1.99999.1",
        "message_imprint": {"hash_algorithm": {"algorithm": "sha256"}, "hashed_message": sha256(target)},
        "serial_number": 1, "gen_time": gen_time,
    }).dump()
    attrs = [
        cms.CMSAttribute({"type": "content_type", "values": [cms.ContentType("tst_info")]}),
        cms.CMSAttribute({"type": "message_digest", "values": [core.OctetString(sha256(tst))]}),
    ]
    if ess == "v2":
        attrs.append(cms.CMSAttribute({"type": "signing_certificate_v2", "values": [tsp.SigningCertificateV2({
            "certs": [tsp.ESSCertIDv2({"hash_algorithm": {"algorithm": "sha256"}, "cert_hash": sha256(tsa_der)})]})]}))
    elif ess == "v1":
        attrs.append(cms.CMSAttribute({"type": "signing_certificate", "values": [tsp.SigningCertificate({
            "certs": [tsp.ESSCertID({"cert_hash": hashlib.sha1(tsa_der).digest()})]})]}))
    attrs += [a for a in attrs if a["type"].native == twice]
    signed_attrs = cms.CMSAttributes(attrs)
    signer = cms.SignerInfo({
        "version": "v1",
        "sid": cms.SignerIdentifier({"issuer_and_serial_number": {
            "issuer": a_cert["tbs_certificate"]["issuer"], "serial_number": a_cert["tbs_certificate"]["serial_number"]}}),
        "digest_algorithm": {"algorithm": "sha256"},
        "signed_attrs": signed_attrs,
        "signature_algorithm": algos.SignedDigestAlgorithm({"algorithm": sig_hash + "_rsa"}),
        "signature": tsa_key.sign(signed_attrs.dump(), padding.PKCS1v15(),
                                  {"sha256": hashes.SHA256, "sha512": hashes.SHA512}[sig_hash]()),
    })
    if pss:
        mgf = {"sha256": hashes.SHA256, "sha1": hashes.SHA1}[pss]()
        signer["signature_algorithm"] = algos.SignedDigestAlgorithm({"algorithm": "rsassa_pss", "parameters": {
            "hash_algorithm": {"algorithm": "sha256"}, "mask_gen_algorithm": {"algorithm": "mgf1", "parameters": {"algorithm": pss}},
            "salt_length": 32}})
        signer["signature"] = tsa_key.sign(signed_attrs.dump(), padding.PSS(padding.MGF1(mgf), 32), hashes.SHA256())
    return cms.ContentInfo({"content_type": "signed_data", "content": cms.SignedData({
        "version": "v3", "digest_algorithms": [{"algorithm": "sha256"}],
        "encap_content_info": {"content_type": "tst_info", "content": core.ParsableOctetString(tst)},
        "certificates": [a_cert] + [a_x509.Certificate.load(c.public_bytes(DER)) for c in chain],
        "signer_infos": [signer] * signers,
    })}).dump()


# ── JAdES (General JWS JSON Serialization, sigD ObjectIdByURIHash) ──────────

def jws_sign(alg: str, key, signing_input: bytes) -> bytes:
    h = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}[alg[2:]]
    if alg[:2] == "RS":
        return key.sign(signing_input, padding.PKCS1v15(), h())
    if alg[:2] == "PS":
        return key.sign(signing_input, padding.PSS(padding.MGF1(h()), h.digest_size), h())
    r, s = utils.decode_dss_signature(key.sign(signing_input, ec.ECDSA(h())))
    n = (key.curve.key_size + 7) // 8
    return r.to_bytes(n, "big") + s.to_bytes(n, "big")


def seal(objects, *, alg: str = "PS256", key=None, chain=None, stamp=None, header_edit=None, iat: datetime = T0) -> dict:
    """objects: [(uri, sha256 hex, content type)], object 0 being the envelope reference.
    stamp: None, or a function(signature value as base64url ASCII) -> token DER."""
    key, chain = key or K["seal"], chain or [SEAL, CA]
    leaf = chain[0].public_bytes(DER)
    header = {
        "alg": alg, "iat": int(iat.timestamp()), "x5t#S256": b64u(sha256(leaf)),
        "x5c": [base64.b64encode(c.public_bytes(DER)).decode() for c in chain],
        "crit": ["sigD", "b64"], "b64": False,
        "sigD": {"mId": BY_URI_HASH, "pars": [u for u, _, _ in objects], "hashM": "S256",
                 "hashV": [b64u(bytes.fromhex(h)) for _, h, _ in objects], "ctys": [c or "" for _, _, c in objects]},
    }
    if header_edit:
        header_edit(header)
    prot = b64u(json.dumps(header, separators=(",", ":")).encode())
    sig = b64u(jws_sign(alg, key, (prot + ".").encode("ascii")))
    entry: dict = {"protected": prot, "signature": sig}
    if stamp:
        component = {"sigTst": {"tstTokens": [{"val": base64.b64encode(stamp(sig.encode("ascii"))).decode()}]}}
        entry["header"] = {"etsiU": [b64u(json.dumps(component, separators=(",", ":")).encode())]}
    return {"signatures": [entry]}


OBJ = [("sigill-envelope.json", sha256(b"an envelope").hex(), "application/vnd.sigill.agent-execution+json"),
       ("objects/00000000-0000-4000-8000-000000000001", sha256(b'{"voucher":4471}').hex(), "application/json")]
DIGESTS = {u: h for u, h, _ in OBJ}
TRUST = {"signer": "trust/signer-anchors.pem", "tsa": "trust/tsa-anchors.pem",
         "qualifiedTsa": "trust/qualified-tsa-anchors.pem"}
SUBJECT = "CN=ACME AS Seal,2.5.4.97=NTRNO-999999999,O=ACME AS,C=NO"
ISSUER = "CN=Local Verification Test Issuing CA,O=ACME AS,C=NO"
OK_OBJECTS = [[u, True] for u, _, _ in OBJ]


def expect(**over) -> dict:
    e = {"signatureValid": True, "complete": True, "objects": OK_OBJECTS, "missing": [], "unreferenced": [],
         "pqc": "absent",
         "certificate": {"subject": SUBJECT, "issuer": ISSUER, "notAfter": "2028-01-01T00:00:00Z",
                         "trust": "trusted_chain"},
         "timestamp": None}
    e.update(over)
    return e


def cert_of(c, trust: str) -> dict:
    return {"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(),
            "notAfter": c.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"), "trust": trust}


def ts(valid: bool = True, trust: str = "trusted_chain", tsa_name: str = "Local Verification Test TSA") -> dict:
    return {"genTime": "2026-11-02T10:00:00Z", "tsaName": tsa_name, "signatureValid": valid, "trust": trust}


def edited(sig: dict, fn) -> dict:
    out = copy.deepcopy(sig)
    fn(out["signatures"][0])
    return out


def flip(s: str) -> str:
    return ("B" if s[0] == "A" else "A") + s[1:]


def cases() -> list[dict]:
    out: list[dict] = []

    def add(name_: str, about: str, signature: dict, expected: dict, *, digests=None, trust=None) -> None:
        out.append({"name": name_, "about": about, "at": AT, "trust": trust or TRUST, "signature": signature,
                    "digests": DIGESTS if digests is None else digests, "expected": expected})

    stamped = seal(OBJ, stamp=lambda t: token(t, chain=[TSA_ROOT]))
    add("01-valid-ps256-timestamped", "A PS256 seal with a signature timestamp; signer and TSA chain to the anchors.",
        stamped, expect(timestamp=ts()))
    add("02-valid-rs256", "RS256, no timestamp.", seal(OBJ, alg="RS256"), expect())
    add("03-valid-es256", "ES256 with a P-256 key, no timestamp.", seal(OBJ, alg="ES256", key=K["seal_ec"], chain=[SEAL_EC, CA]),
        expect(certificate=cert_of(SEAL_EC, "trusted_chain")))
    add("04-valid-ps384", "PS384.", seal(OBJ, alg="PS384"), expect())

    changed = dict(DIGESTS, **{OBJ[1][0]: sha256(b'{"voucher":4472}').hex()})
    add("10-object-changed", "One character of an object differs: its digest no longer matches. The signature itself is valid.",
        stamped, expect(complete=False, objects=[[OBJ[0][0], True], [OBJ[1][0], False]], timestamp=ts()), digests=changed)
    add("11-object-missing", "No digest is supplied for one signed object.", stamped,
        expect(complete=False, objects=[[OBJ[0][0], True], [OBJ[1][0], False]], missing=[OBJ[1][0]], timestamp=ts()),
        digests={OBJ[0][0]: DIGESTS[OBJ[0][0]]})
    add("12-unreferenced-digest", "A digest is supplied for a URI the signature never signed: reported, never accepted.",
        stamped, expect(unreferenced=["objects/not-signed"], timestamp=ts()),
        digests=dict(DIGESTS, **{"objects/not-signed": "00" * 32}))

    add("20-signature-value-changed", "The signature value was altered.",
        edited(seal(OBJ), lambda e: e.update(signature=flip(e["signature"]))), expect(signatureValid=False, complete=False))

    def swap_hash(e: dict) -> None:
        h = json.loads(base64.urlsafe_b64decode(e["protected"] + "=" * (-len(e["protected"]) % 4)))
        h["sigD"]["hashV"][1] = b64u(sha256(b'{"voucher":4472}'))
        e["protected"] = b64u(json.dumps(h, separators=(",", ":")).encode())
    add("21-protected-header-changed", "A signed digest was replaced after signing: the digests match, the signature does not.",
        edited(seal(OBJ), swap_hash), expect(signatureValid=False, complete=False), digests=changed)
    add("22-algorithm-does-not-fit-key", "The header says ES256, the certificate holds an RSA key.",
        seal(OBJ, alg="RS256", header_edit=lambda h: h.update(alg="ES256")), expect(signatureValid=False, complete=False))
    add("23-b64-absent", "Without b64: false the signature digests base64url-encoded objects; raw digests cannot verify it.",
        seal(OBJ, header_edit=lambda h: (h.pop("b64"), h.update(crit=["sigD"]))), expect(signatureValid=False, complete=False))
    add("24-sigd-not-critical", "sigD is not listed in crit (TS 119 182-1 §5.1.9).",
        seal(OBJ, header_edit=lambda h: h.update(crit=["b64"])), expect(signatureValid=False, complete=False))
    add("25-certificate-reference-mismatch", "x5t#S256 names another certificate than x5c[0].",
        seal(OBJ, header_edit=lambda h: h.update({"x5t#S256": b64u(sha256(b"another certificate"))})),
        expect(signatureValid=False, complete=False))

    add("30-unlisted-root", "A valid chain to a root the caller did not list.", seal(OBJ, key=K["other"], chain=[OTHER, OTHER_ROOT]),
        expect(certificate=cert_of(OTHER, "valid_untrusted_chain")))
    add("31-self-signed", "A self-signed signing certificate that is not an anchor.", seal(OBJ, key=K["self"], chain=[SELF]),
        expect(certificate=cert_of(SELF, "self_signed")))
    add("32-issuer-not-supplied", "x5c holds only the leaf and its issuer is not an anchor: no path.", seal(OBJ, chain=[SEAL]),
        expect(certificate=cert_of(SEAL, "issuer_distinct")))
    add("33-leaf-is-an-anchor", "The signing certificate itself is listed.", seal(OBJ, key=K["self"], chain=[SELF]),
        expect(certificate=cert_of(SELF, "trusted_chain")), trust=dict(TRUST, signer="trust/self-signed-seal.pem"))
    add("34-expired-without-timestamp", "The certificate expired before the verification time and nothing proves when it signed.",
        seal(OBJ, key=K["expired"], chain=[EXPIRED, CA]), expect(certificate=cert_of(EXPIRED, "issuer_distinct")))
    add("35-expired-with-timestamp", "The same certificate, with a timestamp from while it was valid: judged at that time.",
        seal(OBJ, key=K["expired"], chain=[EXPIRED, CA], stamp=lambda t: token(t, chain=[TSA_ROOT])),
        expect(certificate=cert_of(EXPIRED, "trusted_chain"), timestamp=ts()))

    add("40-timestamp-over-other-bytes", "The token is genuine but stamps something else (TS 119 182-1 §5.3.4).",
        seal(OBJ, stamp=lambda t: token(b"something else", chain=[TSA_ROOT])), expect(timestamp=ts(valid=False)))
    add("41-timestamp-unlisted-tsa", "A valid token from a TSA the caller did not list.",
        seal(OBJ, stamp=lambda t: token(t, QTSA, K["qtsa"], [QTSA_ROOT])),
        expect(timestamp=ts(trust="untrusted", tsa_name="Local Verification Test Qualified TSA")),
        trust=dict(TRUST, qualifiedTsa=None))
    add("42-timestamp-qualified", "The TSA chains to an anchor the caller lists as qualified.",
        seal(OBJ, stamp=lambda t: token(t, QTSA, K["qtsa"], [QTSA_ROOT])),
        expect(timestamp=ts(trust="qualified", tsa_name="Local Verification Test Qualified TSA")))
    add("43-timestamp-tsa-second-purpose", "The TSA certificate has a second key purpose (RFC 3161 §2.3).",
        seal(OBJ, stamp=lambda t: token(t, BAD_TSA, K["bad_tsa"], [TSA_ROOT])),
        expect(timestamp=ts(valid=False, trust="untrusted", tsa_name="TSA with a second purpose")))
    add("44-timestamp-eku-not-critical", "The TSA certificate's extended key usage is not critical (RFC 3161 §2.3).",
        seal(OBJ, stamp=lambda t: token(t, LOOSE_TSA, K["loose_tsa"], [TSA_ROOT])),
        expect(timestamp=ts(valid=False, trust="untrusted", tsa_name="TSA with a non-critical EKU")))
    add("45-timestamp-no-signing-certificate", "The token carries no ESSCertID / ESSCertIDv2 (RFC 3161 §2.4.2, RFC 5816).",
        seal(OBJ, stamp=lambda t: token(t, chain=[TSA_ROOT], ess="none")), expect(timestamp=ts(valid=False, trust="untrusted")))
    add("46-timestamp-esscertid-v1", "A token with the older ESSCertID (SHA-1 of the certificate) is accepted.",
        seal(OBJ, stamp=lambda t: token(t, chain=[TSA_ROOT], ess="v1")), expect(timestamp=ts()))
    add("47-timestamp-unparseable", "sigTst holds bytes that are not a token: the signature has no timestamp.",
        edited(seal(OBJ), lambda e: e.update(header={"etsiU": [b64u(json.dumps(
            {"sigTst": {"tstTokens": [{"val": base64.b64encode(b"not a token").decode()}]}}).encode())]})), expect())

    def add_ml_dsa(sig: dict) -> dict:
        out_ = copy.deepcopy(sig)
        h = {"alg": "ML-DSA-87", "crit": ["sigD", "b64"], "b64": False,
             "sigD": {"mId": BY_URI_HASH, "pars": [u for u, _, _ in OBJ], "hashM": "S512",
                      "hashV": [b64u(hashlib.sha512(b"x").digest()) for _ in OBJ]}}
        out_["signatures"].append({"protected": b64u(json.dumps(h, separators=(",", ":")).encode()), "signature": b64u(b"\0" * 64)})
        return out_
    add("50-hybrid-not-checked", "A second, ML-DSA entry: a local verifier does not check it, so the record is never complete.",
        add_ml_dsa(seal(OBJ)), expect(complete=False, pqc="not_checked"))

    forged = seal(OBJ, key=K["other"], chain=[OTHER, OTHER_ROOT])
    forged["signatures"][0]["signature"] = flip(forged["signatures"][0]["signature"])
    both = {"signatures": forged["signatures"] + seal(OBJ)["signatures"]}
    add("51-first-valid-entry-wins", "Two classical entries, the first invalid: claims and validity come from the second.",
        both, expect())
    add("52-no-sigd", "No entry with a sigD of mechanism ObjectIdByURIHash.",
        seal(OBJ, header_edit=lambda h: h["sigD"].update(mId="http://uri.etsi.org/19182/ObjectIdByURI")),
        {"signatureValid": False, "complete": False, "objects": [], "missing": [], "unreferenced": [], "pqc": "absent",
         "certificate": None, "timestamp": None})
    # ── What a signature must not get away with ─────────────────────────────
    unlisted = lambda t, **kw: token(t, QTSA, K["qtsa"], [QTSA_ROOT], **kw)  # a valid token from a TSA nobody listed
    no_q = dict(TRUST, qualifiedTsa=None)
    qname = "Local Verification Test Qualified TSA"
    add("60-expired-signer-untrusted-timestamp",
        "An expired signer with a valid token from a TSA the caller did not list: an untrusted clock does not move the judging time.",
        seal(OBJ, key=K["expired"], chain=[EXPIRED, CA], stamp=unlisted),
        expect(certificate=cert_of(EXPIRED, "issuer_distinct"), timestamp=ts(trust="untrusted", tsa_name=qname)), trust=no_q)
    later = datetime(2027, 7, 1, tzinfo=timezone.utc)
    add("61-future-signer-untrusted-timestamp",
        "A signer that is not valid yet, with an untrusted token dated inside its validity.",
        seal(OBJ, key=K["future"], chain=[FUTURE, CA], stamp=lambda t: unlisted(t, gen_time=later)),
        expect(certificate=cert_of(FUTURE, "issuer_distinct"),
               timestamp={"genTime": "2027-07-01T00:00:00Z", "tsaName": qname, "signatureValid": True, "trust": "untrusted"}),
        trust=no_q)
    add("62-first-x5c-entry-unreadable",
        "x5c[0] is not base64 and a real certificate follows: the next entry never takes the signer's place (RFC 7515 §4.1.6).",
        seal(OBJ, header_edit=lambda h: h["x5c"].insert(0, "!!not base64!!")),
        expect(signatureValid=False, complete=False, certificate=None))

    def pem_leaf(h: dict) -> None:
        text = SEAL.public_bytes(serialization.Encoding.PEM)
        h["x5c"][0] = base64.b64encode(text).decode()
        h["x5t#S256"] = b64u(sha256(text))
    add("63-x5c-entry-not-der", "x5c[0] holds the certificate as PEM text, with a matching reference: not one DER certificate.",
        seal(OBJ, header_edit=pem_leaf), expect(signatureValid=False, complete=False, certificate=None))
    add("64-rsa-key-too-small", "RS256 with a 1024-bit key (RFC 7518 §3.3 requires 2048).",
        seal(OBJ, alg="RS256", key=K["small"], chain=[SMALL, CA]),
        expect(signatureValid=False, complete=False, certificate=cert_of(SMALL, "trusted_chain")))
    add("65-hashm-not-sha256", "sigD says SHA-512 over 32-octet values: not SHA-256 digests.",
        seal(OBJ, header_edit=lambda h: h["sigD"].update(hashM="S512")), expect(signatureValid=False, complete=False))
    add("66-header-nested-too-deep", "A protected header nested 70 levels deep is not read: no usable entry.",
        seal(OBJ, header_edit=lambda h: h.update(x=json.loads("[" * 70 + "]" * 70))),
        {"signatureValid": False, "complete": False, "objects": [], "missing": [], "unreferenced": [], "pqc": "absent",
         "certificate": None, "timestamp": None})

    add("70-key-not-for-signatures", "The certificate's key usage is keyEncipherment only (RFC 5280 §4.2.1.3).",
        seal(OBJ, key=K["enc"], chain=[ENC, CA]), expect(certificate=cert_of(ENC, "issuer_distinct")))
    add("71-tsa-certificate-as-signer", "A timestamping certificate under the signer anchor is not an evidence signer.",
        seal(OBJ, key=K["tsa_signer"], chain=[TSA_SIGNER, CA]), expect(certificate=cert_of(TSA_SIGNER, "issuer_distinct")))
    add("72-ca-certificate-as-signer", "The issuing CA's own certificate (keyCertSign, cRLSign) signs the evidence.",
        seal(OBJ, key=K["ca"], chain=[CA, ROOT]), expect(certificate=cert_of(CA, "issuer_distinct")))
    add("73-certificate-signed-with-sha224", "The signer's certificate is signed with SHA-224, outside §4's algorithms.",
        seal(OBJ, key=K["sha224"], chain=[SHA224, CA]), expect(certificate=cert_of(SHA224, "issuer_distinct")))
    add("74-subject-with-reserved-characters", "A comma in one value and a leading '#' in another: escaped per RFC 4514.",
        seal(OBJ, key=K["amp"], chain=[AMP, CA]),
        expect(certificate={"subject": "CN=\\#1 Seal,O=R&D\\, ACME AS,C=NO", "issuer": ISSUER,
                            "notAfter": "2028-01-01T00:00:00Z", "trust": "trusted_chain"}))

    add("75-ca-with-policy-mappings", "The issuing CA carries policy mappings, not critical: refused either way (§4).",
        seal(OBJ, key=K["mapped"], chain=[MAPPED, MAPPED_CA]), expect(certificate=cert_of(MAPPED, "issuer_distinct")))
    add("76-certificate-signed-with-pss", "The signer's certificate is signed with RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32.",
        seal(OBJ, key=K["pss_ok"], chain=[PSS_OK, CA]), expect(certificate=cert_of(PSS_OK, "trusted_chain")))
    add("77-certificate-pss-other-salt", "The same with a salt of 20 octets: parameters this verifier does not check, so not trusted.",
        seal(OBJ, key=K["pss_salt"], chain=[PSS_SALT, CA]), expect(certificate=cert_of(PSS_SALT, "issuer_distinct")))
    add("78-ca-key-on-another-curve", "The issuing CA's key is on P-224: not one of P-256, P-384, P-521.",
        seal(OBJ, key=K["p224_leaf"], chain=[P224_LEAF, P224_CA]), expect(certificate=cert_of(P224_LEAF, "issuer_distinct")))
    add("79-subject-in-t61string", "An organisation name as T61String with Latin-1 octets: read as ISO 8859-1, and never a failed verdict.",
        seal(OBJ, key=K["t61"], chain=[T61, CA]),
        expect(certificate={"subject": "CN=Seal with an old name,O=Åse & Sønn,C=NO", "issuer": ISSUER,
                            "notAfter": "2028-01-01T00:00:00Z", "trust": "trusted_chain"}))
    plain = lambda cn, trust_: {"subject": f"CN={cn},O=ACME AS,C=NO", "issuer": ISSUER, "notAfter": "2028-01-01T00:00:00Z", "trust": trust_}
    add("7a-certificate-repeats-an-extension", "The certificate holds key usage twice (RFC 5280 §4.2): not trusted.",
        seal(OBJ, key=K["twice"], chain=[TWICE, CA]), expect(certificate=plain("Seal with a repeated extension", "issuer_distinct")))
    add("7b-certificate-names-two-algorithms", "The algorithm inside the signed part differs from the one outside (RFC 5280 §4.1.1.2).",
        seal(OBJ, key=K["mixed"], chain=[MIXED, CA]),
        expect(certificate=plain("Seal whose certificate names two algorithms", "issuer_distinct")))

    add("80-token-repeated-message-digest", "The token's signed attributes hold message-digest twice (RFC 5652 §11.2).",
        seal(OBJ, stamp=lambda t: token(t, chain=[TSA_ROOT], twice="message_digest")), expect(timestamp=ts(valid=False, trust="untrusted")))
    add("81-token-two-signers", "A token with two SignerInfos is not a timestamp token (RFC 3161 §2.4.2).",
        seal(OBJ, stamp=lambda t: token(t, chain=[TSA_ROOT], signers=2)), expect())
    add("82-token-digest-and-signature-hash-differ", "message-digest uses SHA-256, the signature SHA-512.",
        seal(OBJ, stamp=lambda t: token(t, chain=[TSA_ROOT], sig_hash="sha512")), expect(timestamp=ts(valid=False, trust="untrusted")))

    def break_lines(e: dict) -> None:
        comp = json.loads(base64.urlsafe_b64decode(e["header"]["etsiU"][0] + "=" * (-len(e["header"]["etsiU"][0]) % 4)))
        v = comp["sigTst"]["tstTokens"][0]["val"]
        comp["sigTst"]["tstTokens"][0]["val"] = v[:64] + "\n" + v[64:]
        e["header"]["etsiU"][0] = b64u(json.dumps(comp, separators=(",", ":")).encode())
    add("83-token-base64-with-line-break", "The token's base64 holds a line break: not base64, so no timestamp.",
        edited(seal(OBJ, stamp=lambda t: token(t, chain=[TSA_ROOT])), break_lines), expect())

    def repeat_member(e: dict) -> None:
        text = base64.urlsafe_b64decode(e["header"]["etsiU"][0] + "=" * (-len(e["header"]["etsiU"][0]) % 4)).decode()
        e["header"]["etsiU"][0] = b64u((text[:-1] + ',"sigTst":{}}').encode())
    add("84-etsiu-component-repeats-a-member", "An etsiU component with a repeated member name is not read: no timestamp.",
        edited(seal(OBJ, stamp=lambda t: token(t, chain=[TSA_ROOT])), repeat_member), expect())
    then = datetime(2026, 3, 1, tzinfo=timezone.utc)
    add("85-tsa-certificate-expired-since", "The TSA's certificate was valid when it stamped and has expired since: the token still counts (a limit of §6).",
        seal(OBJ, stamp=lambda t: token(t, OLD_TSA, K["old_tsa"], [TSA_ROOT], gen_time=then)),
        expect(timestamp={"genTime": "2026-03-01T00:00:00Z", "tsaName": "TSA whose certificate has expired",
                          "signatureValid": True, "trust": "trusted_chain"}))

    add("86-token-signed-with-pss", "A token signed with RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32.",
        seal(OBJ, stamp=lambda t: token(t, chain=[TSA_ROOT], pss="sha256")), expect(timestamp=ts()))
    add("87-token-pss-other-mgf", "The same with MGF1 over SHA-1: parameters this verifier does not check.",
        seal(OBJ, stamp=lambda t: token(t, chain=[TSA_ROOT], pss="sha1")), expect(timestamp=ts(valid=False, trust="untrusted")))

    spaced = {u: "\t" + h.upper() + "\r\n" for u, h in DIGESTS.items()}
    add("90-digests-with-space-and-case", "Supplied digests in upper case with tab, CR and LF around them match.", seal(OBJ), expect(), digests=spaced)
    add("91-digest-with-other-padding", "A unit separator (U+001F) is not removed: that digest does not match.", seal(OBJ),
        expect(complete=False, objects=[[OBJ[0][0], True], [OBJ[1][0], False]]),
        digests=dict(DIGESTS, **{OBJ[1][0]: "\x1f" + DIGESTS[OBJ[1][0]]}))
    add("92-unreferenced-in-code-point-order", "Unreferenced URIs are listed in code-point order: U+E000 before U+10000.", seal(OBJ),
        expect(unreferenced=["urn:\ue000", "urn:\U00010000"]),
        digests=dict(DIGESTS, **{"urn:\U00010000": "00" * 32, "urn:\ue000": "00" * 32}))
    return out


# ── A whole run, sealed with the same PKI ───────────────────────────────────

class Sealer:
    """`POST /seal/sign-hashes`, answered here with the test PKI."""

    def __init__(self, key=None, chain=None, tsa=None, start: datetime = T0) -> None:
        self.n, self.key, self.chain, self.start, self.alg = 0, key, chain, start, "PS256"
        self.tsa = tsa or (lambda t, at: token(t, chain=[TSA_ROOT], gen_time=at))

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.n += 1
        at = self.start + timedelta(seconds=self.n)
        objects = [("sigill-envelope.json", body["envelopeHashHex"], body.get("envelopeContentType"))] + \
                  [(o["uri"], o["hashHex"], o.get("contentType")) for o in body["objects"]]
        stamp = (lambda t: self.tsa(t, at)) if body.get("timestamp", True) else None
        return httpx.Response(200, json={"signature": seal(objects, alg=self.alg, key=self.key, chain=self.chain, stamp=stamp, iat=at),
                                         "operationId": None,
                                         "format": "jades-b-t" if stamp else "jades-b-b",
                                         "timestampedBy": "Local Verification Test TSA" if stamp else None,
                                         "qualified": False, "pqc": False})


def run_bundle(sealer=None, evaluator=None) -> dict:
    """evaluator: (key, chain, alg) of an independent verifier that seals a Control Evaluation of the finished run."""
    sealer = sealer or Sealer()
    http = httpx.Client(base_url="https://sigill.invalid", transport=httpx.MockTransport(sealer))
    client = SigillClient(api_key="not-a-key", http_client=http)
    clock = {"t": sealer.start}

    def tick() -> datetime:
        clock["t"] += timedelta(seconds=1)
        return clock["t"]
    agent = AgentDefinition(
        agent_id="urn:example:agent:bookkeeping", agent_version="1.0.0", tenant_id="acme",
        configuration=AgentConfiguration(instruction_set=b"Post vouchers for the client.",
                                         tool_manifest=b'{"tools":["read_ledger","post_voucher"]}',
                                         model_config=b'{"temperature":0}', execution_policy=b'{"allow":["read_ledger","post_voucher"]}'))
    run = AgentRun.start(client, agent, certificate_id="00000000-0000-4000-8000-00000000c0de", activity="post-voucher",
                         control_set=AgentControlSet("bakery-mandate", "1", b'{"controls":["voucher-posted"]}'),
                         timestamp_policy=AgentTimestampPolicy(), retain_payloads=True, _clock=tick)
    call = run.begin_tool_call("post_voucher", b'{"voucher":4471,"amount":"1250.00"}', operation="write", consequential=True)
    call.complete(b'{"posted":true,"voucher":4471}')
    finished = run.finish()
    if evaluator:
        sealer.key, sealer.chain, sealer.alg = evaluator
        finished = finished.with_evaluations(ControlEvaluation.seal(client, ControlEvaluationRequest(
            certificate_id="00000000-0000-4000-8000-0000000eva11", verifier_id="urn:example:verifier:ledger-state",
            verifier_version="1.0.0", control_artifact=run.control_artifact, run_end=finished.artifacts[-1],
            observed_state=[AgentRunObject.json("observed-state", {"voucher": 4471, "posted": True})],
            controls=[ControlResult("voucher-posted", "PASS")], overall="PASS"), _clock=tick))
    return finished.to_dict()


def main() -> None:
    def write(rel: str, text: str) -> None:
        p = HERE / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    write("trust/signer-anchors.pem", pem(ROOT))
    write("trust/tsa-anchors.pem", pem(TSA_ROOT))
    write("trust/qualified-tsa-anchors.pem", pem(QTSA_ROOT))
    write("trust/self-signed-seal.pem", pem(SELF))
    signature_cases = cases()
    write("signatures.json", json.dumps(signature_cases, indent=2) + "\n")

    bundle = run_bundle()
    uri = next(u for u, b in bundle["payloads"].items() if base64.b64decode(b) == b'{"voucher":4471,"amount":"1250.00"}')
    tampered = copy.deepcopy(bundle)
    tampered["payloads"][uri] = base64.b64encode(b'{"voucher":4471,"amount":"1250.01"}').decode()
    forged = run_bundle(Sealer(K["fake"], [FAKE], lambda t, at: token(t, FAKE_TSA, K["fake_tsa"], gen_time=at)))
    backdated = run_bundle(Sealer(K["expired"], [EXPIRED, CA], lambda t, at: token(t, FAKE_TSA, K["fake_tsa"], gen_time=at)))
    pin = lambda c: ["--expected-signer", b64u(sha256(c.public_bytes(DER)))]
    evaluated = run_bundle(evaluator=(K["seal_ec"], [SEAL_EC, CA], "ES256"))
    unknown_evaluator = run_bundle(evaluator=(K["other"], [OTHER, OTHER_ROOT], "PS256"))
    del unknown_evaluator["evaluations"][0]["signature"]["signatures"][0]["header"]  # and its timestamp is gone
    unreadable_evaluation = run_bundle(evaluator=(K["other"], [OTHER, OTHER_ROOT], "PS256"))
    unreadable_evaluation["evaluations"][0]["envelope"]["extensions"] = {"example": 2 ** 60}  # not I-JSON
    flat = copy.deepcopy(bundle)
    for a in [flat["controlArtifact"], *flat["artifacts"]]:
        a["signature"] = a["signature"]["signatures"][0]  # the same JWS in Flattened serialization
    late = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)  # after the expired certificate's last day
    after_expiry = run_bundle(Sealer(K["expired"], [EXPIRED, CA], start=late))
    runs = [
        {"name": "09-run-with-an-evaluation", "at": AT, "trust": TRUST, "bundle": evaluated, "cliExit": 0,
         "about": "Run with a Control Evaluation sealed by an independent verifier whose certificate chains to the anchors.",
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok"}, "findingsContain": []}},
        {"name": "10-run-evaluation-by-nobody-listed", "at": AT, "trust": TRUST, "bundle": unknown_evaluator, "cliExit": 1,
         "about": "The same run with an evaluation sealed by a certificate under an unlisted root, its timestamp removed. "
                  "An evaluation never changes the run verdict, but its signer is judged on its own: not exit 0.",
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok"}, "findingsContain": []}},
        {"name": "12-run-evaluation-not-readable", "at": AT, "trust": TRUST, "bundle": unreadable_evaluation, "cliExit": 1,
         "about": "An evaluation by an unlisted signer whose envelope holds a number I-JSON cannot state: the run "
                  "verifier refuses it before looking at its signature. It must not pass for want of a verdict.",
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok"}, "findingsContain": []}},
        {"name": "11-run-flattened-pinned", "at": AT, "trust": dict(TRUST, signer="trust/self-signed-seal.pem"),
         "bundle": flat, "cliExit": 0, "cliArgs": pin(SEAL),
         "about": "Run 08 with every signature in Flattened JWS serialization: the pin still finds the certificate.",
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok"}, "findingsContain": []}},
        {"name": "06-run-read-after-the-certificate-expired", "at": "2028-06-01T00:00:00Z", "trust": TRUST, "bundle": bundle,
         "cliExit": 0,
         "about": "Run 01, read in 2028 when its certificate has expired. Its Control Artifact and run_end carry trusted "
                  "timestamps from while the certificate was valid, and the chain binds every event between them.",
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok", "timestamps": "ok"}, "findingsContain": [],
                      "warningsContain": ["does not chain to a trusted root"]}},
        {"name": "07-run-sealed-after-expiry-pinned", "at": AT, "trust": TRUST, "bundle": after_expiry, "cliExit": 1,
         "cliArgs": pin(EXPIRED),
         "about": "Sealed four days after the certificate expired, timestamped by the listed TSA (a public TSA stamps for "
                  "anyone), and pinned with --expected-signer: a pin does not waive the certificate's validity.",
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok"}, "findingsContain": []}},
        {"name": "08-run-pinned-without-its-anchor", "at": AT, "trust": dict(TRUST, signer="trust/self-signed-seal.pem"),
         "bundle": bundle, "cliExit": 0, "cliArgs": pin(SEAL),
         "about": "Run 01 verified by someone who lists another root but pins the seal certificate itself.",
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok"}, "findingsContain": []}},
        {"name": "01-run-verifies-offline", "about": "A finalized run with its payloads.", "at": AT, "trust": TRUST,
         "bundle": bundle, "cliExit": 0,
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok", "timestamps": "ok",
                                                             "objects": "ok", "chain": "ok"},
                      "findingsContain": []}},
        {"name": "04-run-anyone-could-have-made", "at": AT, "trust": TRUST, "bundle": forged, "cliExit": 1,
         "about": "A consistent run sealed with a self-signed certificate that copies the real subject, and a TSA of the "
                  "forger's own. The library verdict is about consistency and warns; the command line must not exit 0.",
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok"}, "findingsContain": [],
                      "warningsContain": ["does not chain to a trusted root"]}},
        {"name": "05-run-expired-signer-own-clock", "at": AT, "trust": TRUST, "bundle": backdated, "cliExit": 1,
         "about": "Sealed with the key of a certificate that has expired, dated back by a TSA of the forger's own.",
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok"}, "findingsContain": [],
                      "warningsContain": ["does not chain to a trusted root"]}},
        {"name": "02-run-one-character-changed", "about": "The same run; one character of the supplied voucher differs.",
         "at": AT, "trust": TRUST, "bundle": tampered, "cliExit": 1,
         "expected": {"verdict": "run_invalid", "checks": {"signatures": "ok", "objects": "bad"},
                      "findingsContain": ["no longer matches its signed digest"]}},
        {"name": "03-run-unlisted-anchor", "about": "The same run, verified by someone who trusts another root.",
         "at": AT, "trust": dict(TRUST, signer="trust/self-signed-seal.pem"), "bundle": bundle, "cliExit": 1,
         "expected": {"verdict": "run_finalized", "checks": {"signatures": "ok"}, "findingsContain": [],
                      "warningsContain": ["does not chain to a trusted root"]}},
    ]
    write("runs.json", json.dumps(runs, indent=2) + "\n")
    print(f"{len(signature_cases)} signature cases, {len(runs)} runs")


if __name__ == "__main__":
    assert jcs  # the SDK needs it; named here so a missing install fails at once
    main()
