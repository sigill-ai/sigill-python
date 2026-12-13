# Licensed to Sigill under the Apache License, Version 2.0.
# SPDX-License-Identifier: Apache-2.0
"""A :data:`BlindObjectsVerifier` that runs in this process, with no network access and no Sigill service
(``spec/agent-local-verification-v1.md``). It checks what :func:`remote_verifier` asks the service to check: the JWS
signature against ``x5c[0]``, the signed digests, the signer's chain to the caller's trust anchors, and the RFC 3161
signature timestamp.

Needs the ``verify`` extra (``pip install "sigill-sdk[verify]"``): the ``cryptography`` package."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence

from asn1crypto import cms, tsp
from asn1crypto import x509 as asn1_x509

from sigill_sdk._agent_profiles import _b64u_decode, _is_i_json, _reject_constant, _reject_duplicates
from sigill_sdk._agent_types import _depth
from sigill_sdk._agent_verify import (
    BlindObjectsVerdict,
    BlindObjectsVerifier,
    SignatureTimestampInfo,
    SignerCertificateInfo,
)

_BY_URI_HASH = "http://uri.etsi.org/19182/ObjectIdByURIHash"
_TIMESTAMPING = "1.3.6.1.5.5.7.3.8"
_MAX_PATH = 8
_MAX_DEPTH = 64
_MIN_RSA_BITS = 2048  # RFC 7518 §3.3, §3.5; applied to every RSA key this verifier relies on
_SPACE = " \t\r\n"
_NO_CANDIDATE = "Object-level verification needs a classical signature with sigD ObjectIdByURIHash."
_SHA2 = ("sha256", "sha384", "sha512")
_HASHES = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
# Extensions whose constraints this path check does not enforce: a certificate carrying one is never trusted.
# nameConstraints, policyMappings, policyConstraints, inhibitAnyPolicy — critical or not.
_UNENFORCED = ("2.5.29.30", "2.5.29.33", "2.5.29.36", "2.5.29.54")
# Critical extensions it processes. certificatePolicies (2.5.29.32) needs no processing here: with the three
# policy extensions above refused, RFC 5280 §6.1 cannot fail on a policy.
_KNOWN_CRITICAL = ("2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.17", "2.5.29.32")
_TRUSTED_TIME = ("trusted_chain", "qualified")
_GEN_TIME = re.compile(rb"\d{14}(\.\d*[1-9])?Z")  # DER GeneralizedTime: UTC, seconds, no trailing zeros (X.690 §11.7)
_EC_CURVES = ("secp256r1", "secp384r1", "secp521r1")  # P-256, P-384, P-521: the curves of RFC 7518 §3.4
_SHORT = {"2.5.4.3": "CN", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C",
          "2.5.4.9": "STREET", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID"}


def _crypto() -> Any:
    try:
        import cryptography.exceptions  # noqa: F401
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    except ImportError as ex:  # pragma: no cover - exercised only without the extra
        raise ImportError('Local verification needs the "verify" extra: pip install "sigill-sdk[verify]".') from ex
    return x509, hashes, ec, padding, rsa, utils


@dataclass(frozen=True)
class TrustStore:
    """The certificates the caller trusts, DER-encoded. Nothing is trusted that is not listed here: a certificate
    inside a signature or a token proves nothing by itself.

    ``qualified_tsa_anchors`` is the caller's statement that those certificates come from the EU trusted lists; a
    timestamp whose TSA chains to one is reported ``qualified``. The SDK does not read the lists."""

    signer_anchors: Sequence[bytes]
    tsa_anchors: Sequence[bytes] = ()
    qualified_tsa_anchors: Sequence[bytes] = ()

    @classmethod
    def from_pem(cls, signer: bytes, tsa: bytes = b"", qualified_tsa: bytes = b"") -> "TrustStore":
        """Each argument is the bytes of a PEM file with one or more certificates.

        :raises ValueError: an argument that is not empty holds no certificate."""
        x509 = _crypto()[0]
        from cryptography.hazmat.primitives.serialization import Encoding

        def ders(pem: bytes) -> tuple[bytes, ...]:
            return tuple(c.public_bytes(Encoding.DER) for c in x509.load_pem_x509_certificates(pem)) if pem.strip() \
                else ()
        return cls(ders(signer), ders(tsa), ders(qualified_tsa))


def local_verifier(trust: TrustStore, *, at: Optional[datetime] = None) -> BlindObjectsVerifier:
    """A verifier that needs no service. ``at`` is the time a signer's chain is judged at (default: now), unless its
    signature carries a valid timestamp from an authority in the trust store: then it is that timestamp's time.

    Revocation is not checked: no OCSP or CRL is fetched or read. A hybrid (ML-DSA) seal reports ``pqc: not_checked``
    and is therefore never ``complete``, as with :func:`remote_verifier` given SHA-256 digests only."""
    _crypto()
    if trust is None:
        raise ValueError("trust is required")
    if at is not None and (at.tzinfo is None or at.utcoffset() is None):
        raise ValueError("at must be timezone-aware.")

    def verify(signature: dict, digests: Mapping[str, str]) -> BlindObjectsVerdict:
        try:
            return _verify(signature, digests, trust, at or datetime.now(timezone.utc))
        except Exception as ex:  # noqa: BLE001 — malformed evidence is a verdict, never a crash
            return BlindObjectsVerdict(False, False, [], error=f"The signature could not be evaluated: {ex}")
    return verify


# ── The JWS ─────────────────────────────────────────────────────────────────

def _strict_json(data: bytes) -> Any:
    """Strict UTF-8, no repeated member names, no NaN/Infinity, at most 64 levels: what both SDKs read alike."""
    value = json.loads(data.decode("utf-8", errors="strict"), object_pairs_hook=_reject_duplicates,
                       parse_constant=_reject_constant)
    if _depth(value) > _MAX_DEPTH:
        raise ValueError("nested too deeply")
    return value


def _header(entry: Mapping[str, Any]) -> Optional[dict]:
    try:
        parsed = _strict_json(_b64u_decode(entry.get("protected")))
        return parsed if isinstance(parsed, dict) and _is_i_json(parsed) else None
    except Exception:  # noqa: BLE001
        return None


def _sig_d(header: Optional[dict]) -> Optional[dict]:
    sd = header.get("sigD") if header else None
    if not isinstance(sd, dict) or sd.get("mId") != _BY_URI_HASH:
        return None
    pars, hash_v = sd.get("pars"), sd.get("hashV")
    return sd if isinstance(pars, list) and isinstance(hash_v, list) and pars and len(hash_v) == len(pars) else None


def _hex(b64u: Any) -> Optional[str]:
    try:
        return _b64u_decode(b64u).hex() if isinstance(b64u, str) else None
    except Exception:  # noqa: BLE001
        return None


def _crit_ok(header: dict) -> bool:
    """RFC 7515 §4.1.11, RFC 7797 §6, TS 119 182-1 §5.1.9."""
    crit = header.get("crit")
    names: list = []
    if crit is not None:
        if not isinstance(crit, list):
            return False
        for n in crit:
            if not isinstance(n, str) or n not in ("sigD", "b64") or n not in header:
                return False
            names.append(n)
    if "sigD" in header and "sigD" not in names:
        return False
    if "b64" in header and (not isinstance(header["b64"], bool) or (header["b64"] is False and "b64" not in names)):
        return False
    return True


def _cert_ref_ok(header: dict, leaf: bytes) -> bool:
    if "x5t#S256" in header:
        return header["x5t#S256"] == base64.urlsafe_b64encode(hashlib.sha256(leaf).digest()).rstrip(b"=").decode()
    ref = header.get("x5t#o")
    if isinstance(ref, dict):
        alg = ref.get("digAlg")
        name = {"sha-384": "sha384", "S384": "sha384", "sha-512": "sha512", "S512": "sha512"}.get(alg) \
            if isinstance(alg, str) else None
        return name is None or ref.get("digVal") == base64.b64encode(hashlib.new(name, leaf).digest()).decode()
    return True


def _x5c(header: dict) -> Optional[list[bytes]]:
    """``x5c`` as DER. None when ``x5c[0]`` — the signer's certificate (RFC 7515 §4.1.6) — is not there or is not
    base64: a later entry never takes its place. Other entries are path material; an unreadable one is left out."""
    x5c = header.get("x5c")
    if not isinstance(x5c, list) or not x5c:
        return None
    out: list[bytes] = []
    for i, item in enumerate(x5c):
        try:
            out.append(base64.b64decode(item, validate=True))
        except Exception:  # noqa: BLE001
            if i == 0:
                return None
    return out


def _load(der: bytes) -> Any:
    """A certificate from exactly one DER value: no PEM, no container, nothing after it."""
    x509 = _crypto()[0]
    if len(der) < 2 or der[0] != 0x30 or _tlv(der, 0)[2] != len(der):
        raise ValueError("not one DER certificate")
    return x509.load_der_x509_certificate(der)


def _rsa_ok(key: Any) -> bool:
    return key.key_size >= _MIN_RSA_BITS


def _jws_valid(alg: Any, leaf: Any, signing_input: bytes, sig: bytes) -> bool:
    """RFC 7518 §3.3–§3.5. The algorithm must fit the key (an ES256 signature needs a P-256 key; RSA from 2048 bits)."""
    _, hashes, ec, padding, rsa, utils = _crypto()
    if not isinstance(alg, str) or len(alg) != 5 or alg[:2] not in ("RS", "PS", "ES"):
        return False
    h = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}.get(alg[2:])
    if h is None:
        return False
    key = leaf.public_key()
    try:
        if alg[:2] == "ES":
            curve = {"256": ("secp256r1", 32), "384": ("secp384r1", 48), "512": ("secp521r1", 66)}[alg[2:]]
            if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != curve[0] or len(sig) != 2 * curve[1]:
                return False
            der = utils.encode_dss_signature(int.from_bytes(sig[:curve[1]], "big"), int.from_bytes(sig[curve[1]:], "big"))
            key.verify(der, signing_input, ec.ECDSA(h()))
        else:
            if not isinstance(key, rsa.RSAPublicKey) or not _rsa_ok(key):
                return False
            pad = padding.PKCS1v15() if alg[:2] == "RS" else padding.PSS(padding.MGF1(h()), h.digest_size)
            key.verify(sig, signing_input, pad, h())
        return True
    except Exception:  # noqa: BLE001 — InvalidSignature and malformed keys alike
        return False


def _entry_valid(entry: Mapping[str, Any], header: dict, sd: dict) -> tuple[bool, list[bytes], Optional[str]]:
    """(signature valid, x5c, why not). The signing input of a sigD ObjectIdByURIHash signature is
    ``ASCII(protected) "."``: the payload is detached and its digests are in the protected header (TS 119 182-1
    §5.2.8)."""
    x5c = _x5c(header)
    sig = entry.get("signature")
    if x5c is None or not isinstance(sig, str):
        return False, [], "no signing certificate (x5c[0]) or no signature value"
    try:
        leaf = _load(x5c[0])
        sig_bytes = _b64u_decode(sig)
    except Exception:  # noqa: BLE001
        return False, [], "x5c[0] is not a certificate or the signature value is not base64url"
    if not _crit_ok(header):
        return False, x5c, "the protected header's crit, sigD or b64 parameters are not well-formed"
    if not _cert_ref_ok(header, x5c[0]):
        return False, x5c, "the certificate reference does not match x5c[0]"
    if header.get("b64") is not False:
        return False, x5c, "the signature digests base64url-encoded objects (b64 is not false): digests cannot verify it"
    if sd.get("hashM") not in ("S256", "sha-256") or any(len(_hex(h) or "") != 64 for h in sd["hashV"]):
        return False, x5c, "sigD does not carry SHA-256 digests (hashM, hashV)"
    if not _jws_valid(header.get("alg"), leaf, (entry["protected"] + ".").encode("ascii"), sig_bytes):
        return False, x5c, f"the JWS signature ({header.get('alg')}) does not verify against x5c[0]"
    return True, x5c, None


def _verify(signature: Mapping[str, Any], digests: Mapping[str, str], trust: TrustStore, now: datetime) \
        -> BlindObjectsVerdict:
    entries = signature.get("signatures") if isinstance(signature.get("signatures"), list) else \
        [signature] if signature.get("protected") is not None else []
    candidates, hybrid = [], False
    for e in entries:
        if not isinstance(e, dict):
            continue
        header = _header(e)
        sd = _sig_d(header)
        if header is None or sd is None or not isinstance(header.get("alg"), str):
            continue
        if header["alg"].startswith("ML-DSA"):
            hybrid = True
        else:
            candidates.append((e, header, sd))
    if not candidates:
        return BlindObjectsVerdict(False, False, [], error=_NO_CANDIDATE)

    # Claims and validity come from ONE entry: the first valid one, else the first (Envelope v2 §7).
    chosen = None
    for e, header, sd in candidates:
        ok, x5c, why = _entry_valid(e, header, sd)
        if chosen is None or ok:
            chosen = (e, header, sd, ok, x5c, why)
        if ok:
            break
    entry, header, sd, valid, x5c, why = chosen

    objects, missing, seen = [], [], set()
    for i, p in enumerate(sd["pars"]):
        par = p if isinstance(p, str) else f"#{i}"
        seen.add(par)
        declared, supplied = _hex(sd["hashV"][i]), digests.get(par)
        if declared is None or not isinstance(supplied, str) or not supplied.strip(_SPACE):
            objects.append((par, False))
            missing.append(par)
        else:
            objects.append((par, supplied.strip(_SPACE).lower() == declared))
    pqc = "not_checked" if hybrid else "absent"

    stamp, stamp_time = _sig_tst(entry, trust)
    return BlindObjectsVerdict(
        signature_valid=valid,
        complete=valid and all(m for _, m in objects) and pqc == "absent",
        objects=objects,
        missing=missing,
        unreferenced=sorted(u for u in digests if u not in seen),
        timestamp=stamp,
        certificate=_certificate(x5c, trust, stamp_time or now),
        error=why,
        pqc=pqc,
    )


# ── Certificates ────────────────────────────────────────────────────────────

def _time(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + (f".{dt.microsecond // 1000:03d}" if dt.microsecond else "") + "Z"


def _tlv(data: bytes, pos: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of the DER value at ``pos`` (single-octet tags)."""
    tag, length, pos = data[pos], data[pos + 1], pos + 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4:
            raise ValueError("unsupported length")
        length, pos = int.from_bytes(data[pos:pos + n], "big"), pos + n
    if pos + length > len(data):
        raise ValueError("truncated")
    return tag, pos, pos + length


def _escape(v: str) -> str:
    out = "".join("\\" + ch if ch in '\\"+,;<>' else "\\00" if ch == "\0" else ch for ch in v)
    if out[:1] in ("#", " "):
        out = "\\" + out
    if out.endswith(" ") and not out.endswith("\\ "):
        out = out[:-1] + "\\ "
    return out


def _atvs(name_der: bytes) -> list[list[tuple[str, Optional[str], str]]]:
    """A Name as RDNs of (type OID, text or None, ``#hex`` of the value's DER). The text is the octets of a UTF8,
    Printable, IA5, Numeric or Visible string read as UTF-8, of a BMPString as UTF-16BE, of a T61String as
    ISO 8859-1 (§4); None for any other type or octets that do not decode."""
    rdns = []
    _, pos, end = _tlv(name_der, 0)
    while pos < end:
        _, set_pos, set_end = _tlv(name_der, pos)
        parts = []
        while set_pos < set_end:
            _, atv_pos, atv_end = _tlv(name_der, set_pos)
            _, _, oid_end = _tlv(name_der, atv_pos)
            oid = asn1_x509.ObjectIdentifier.load(name_der[atv_pos:oid_end]).dotted
            tag, v_start, v_end = _tlv(name_der, oid_end)
            raw, text = name_der[v_start:v_end], None
            try:
                if tag in (0x0C, 0x13, 0x16, 0x12, 0x1A):
                    text = raw.decode("utf-8", errors="strict")
                elif tag == 0x1E:
                    text = raw.decode("utf-16-be", errors="strict")
                elif tag == 0x14:
                    text = raw.decode("latin-1")
            except ValueError:
                pass
            parts.append((oid, text, "#" + name_der[oid_end:v_end].hex()))
            set_pos = atv_end
        rdns.append(parts)
        pos = set_end
    return rdns


def _rfc4514(name_der: bytes) -> str:
    """RFC 4514 as §4 defines it: RDNs in reverse order, the nine short names, and a value this cannot read as
    text in its ``#hex`` form — a display string never fails a verdict."""
    return ",".join("+".join(_SHORT.get(oid, oid) + "=" + (hexed if text is None else _escape(text))
                             for oid, text, hexed in rdn) for rdn in reversed(_atvs(name_der)))


def _common_name(name_der: bytes) -> Optional[str]:
    """The last common name of the Name that reads as text."""
    for rdn in reversed(_atvs(name_der)):
        for oid, text, _ in reversed(rdn):
            if oid == "2.5.4.3" and text is not None:
                return text
    return None


def _name(der: bytes, which: str) -> bytes:
    """The encoded subject or issuer of a certificate: compared and printed as bytes, never through a parser that
    may refuse an old string type."""
    return asn1_x509.Certificate.load(der)["tbs_certificate"][which].dump()


def _certificate(x5c: list[bytes], trust: TrustStore, at: datetime) -> Optional[SignerCertificateInfo]:
    try:
        leaf = _load(x5c[0])
    except Exception:  # noqa: BLE001 — also: no x5c at all
        return None
    return SignerCertificateInfo(_rfc4514(_name(x5c[0], "subject")), _rfc4514(_name(x5c[0], "issuer")),
                                 _time(leaf.not_valid_after_utc), _chain_trust(x5c, trust.signer_anchors, at, "signer"))


def _pss_ok(alg: Any, name: str) -> bool:
    """RSASSA-PSS as this verifier checks it: the hash, MGF1 with the same hash, a salt of the hash's length and
    the default trailer — whatever else the parameters declare is not verified, so it is refused."""
    p = alg["parameters"]
    return (p["hash_algorithm"]["algorithm"].native == name and p["mask_gen_algorithm"]["algorithm"].native == "mgf1"
            and p["mask_gen_algorithm"]["parameters"]["algorithm"].native == name
            and p["salt_length"].native == hashlib.new(name).digest_size and p["trailer_field"].native == "trailer_field_bc")


def _key_verifies(key: Any, kind: str, name: str, sig: bytes, data: bytes) -> bool:
    """One signature check for certificates and tokens: RSA from 2048 bits with PKCS#1 v1.5 or PSS, ECDSA on
    P-256, P-384 or P-521, with SHA-256, SHA-384 or SHA-512."""
    _, hashes, ec, padding, rsa, _ = _crypto()
    h = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}[name]
    try:
        if isinstance(key, rsa.RSAPublicKey) and _rsa_ok(key) and kind == "rsassa_pkcs1v15":
            key.verify(sig, data, padding.PKCS1v15(), h())
        elif isinstance(key, rsa.RSAPublicKey) and _rsa_ok(key) and kind == "rsassa_pss":
            key.verify(sig, data, padding.PSS(padding.MGF1(h()), h.digest_size), h())
        elif isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name in _EC_CURVES and kind == "ecdsa":
            key.verify(sig, data, ec.ECDSA(h()))
        else:
            return False
        return True
    except Exception:  # noqa: BLE001
        return False


def _signed_by(child_der: bytes, child: Any, issuer_der: bytes, issuer: Any) -> bool:
    """The child names the issuer (encoded names equal), and the issuer's key verifies the child's signature with
    an algorithm of §4, stated identically inside and outside the signed part (RFC 5280 §4.1.1.2)."""
    try:
        c = asn1_x509.Certificate.load(child_der)
        alg = c["signature_algorithm"]
        if _name(child_der, "issuer") != _name(issuer_der, "subject") or c["tbs_certificate"]["signature"].dump() != alg.dump():
            return False
        kind, name = alg.signature_algo, alg.hash_algo
        if kind not in ("rsassa_pkcs1v15", "rsassa_pss", "ecdsa") or name not in _SHA2:
            return False
        if kind == "rsassa_pss" and not _pss_ok(alg, name):
            return False
        return _key_verifies(issuer.public_key(), kind, name, child.signature, child.tbs_certificate_bytes)
    except Exception:  # noqa: BLE001
        return False


def _self_signed(der: bytes, cert: Any) -> bool:
    return _name(der, "subject") == _name(der, "issuer") and _signed_by(der, cert, der, cert)


def _chain_trust(chain: Sequence[bytes], anchors: Sequence[bytes], at: datetime, role: str) -> str:
    """trusted_chain | valid_untrusted_chain | self_signed | issuer_distinct — the values the service reports.

    shortcut: checks signatures, validity at ``at``, basicConstraints, key usage, and refuses to trust what it
    cannot enforce (name and policy constraints, unknown critical extensions); it is not all of RFC 5280 §6.
    Replace with a full path validator when chains with such constraints must be accepted."""
    x509 = _crypto()[0]
    pool: list[tuple[bytes, Any]] = []
    for der in list(chain[1:]) + list(anchors):
        try:
            pool.append((der, _load(der)))
        except Exception:  # noqa: BLE001
            pass
    anchor_set = set(anchors)

    def in_time(c: Any) -> bool:
        return c.not_valid_before_utc <= at <= c.not_valid_after_utc

    def ext(c: Any, cls: Any) -> Any:
        try:
            return c.extensions.get_extension_for_class(cls).value
        except x509.ExtensionNotFound:
            return None

    def enforceable(c: Any, is_leaf: bool) -> bool:
        try:
            return enforceable_(c, is_leaf)
        except Exception:  # noqa: BLE001 — e.g. an extension that appears twice (RFC 5280 §4.2 forbids it)
            return False

    def enforceable_(c: Any, is_leaf: bool) -> bool:
        for e in c.extensions:
            oid = e.oid.dotted_string
            if oid in _UNENFORCED or (e.critical and oid not in _KNOWN_CRITICAL):
                return False
        ku = ext(c, x509.KeyUsage)
        if is_leaf:
            # A key not meant for signatures does not sign evidence or tokens (RFC 5280 §4.2.1.3); a TSA's
            # certificate (RFC 3161 §2.3) is not a signer's.
            if ku is not None and not (ku.digital_signature or ku.content_commitment):
                return False
            eku = ext(c, x509.ExtendedKeyUsage)
            return not (role == "signer" and eku is not None and any(u.dotted_string == _TIMESTAMPING for u in eku))
        bc = ext(c, x509.BasicConstraints)
        return bc is not None and bc.ca and (ku is None or ku.key_cert_sign)

    try:
        cur_der, cur = chain[0], _load(chain[0])
    except Exception:  # noqa: BLE001
        return "issuer_distinct"
    sound = in_time(cur) and enforceable(cur, True)
    if sound and cur_der in anchor_set:
        return "trusted_chain"
    if _self_signed(cur_der, cur):
        return "self_signed"
    if not sound:
        return "issuer_distinct"
    for depth in range(_MAX_PATH):
        if _self_signed(cur_der, cur):
            return "valid_untrusted_chain"  # a root the caller did not list
        # An anchor first: the shortest trusted path wins.
        issuers = sorted((p for p in pool if _signed_by(cur_der, cur, p[0], p[1])), key=lambda p: p[0] not in anchor_set)
        nxt = next((p for p in issuers if in_time(p[1]) and enforceable(p[1], False)
                    and _path_len_ok(p[1], depth)), None)
        if nxt is None:
            return "issuer_distinct"
        if nxt[0] in anchor_set:
            return "trusted_chain"
        cur_der, cur = nxt
    return "issuer_distinct"


def _path_len_ok(issuer: Any, cas_below: int) -> bool:
    x509 = _crypto()[0]
    try:
        limit = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length
    except Exception:  # noqa: BLE001
        return False
    return limit is None or cas_below <= limit


# ── The signature timestamp ─────────────────────────────────────────────────

def _sig_tst(entry: Mapping[str, Any], trust: TrustStore) -> tuple[Optional[SignatureTimestampInfo], Optional[datetime]]:
    """The first ``sigTst`` of ``etsiU`` and its first token. Its message imprint must cover the base64url-encoded
    JWS Signature Value (TS 119 182-1 §5.3.4). Returns the info and, when the token establishes time, that time."""
    unprotected, sig = entry.get("header"), entry.get("signature")
    etsi_u = unprotected.get("etsiU") if isinstance(unprotected, dict) else None
    if not isinstance(etsi_u, list) or not isinstance(sig, str):
        return None, None
    for element in etsi_u:
        component = element
        if isinstance(element, str):  # base64url incorporation (§5.3.1)
            try:
                component = _strict_json(_b64u_decode(element))
            except Exception:  # noqa: BLE001
                continue
        tst = component.get("sigTst") if isinstance(component, dict) else None
        tokens = tst.get("tstTokens") if isinstance(tst, dict) else None
        if not isinstance(tokens, list) or not tokens or not isinstance(tokens[0], dict) \
                or not isinstance(tokens[0].get("val"), str):
            continue
        try:
            return _token(base64.b64decode(tokens[0]["val"], validate=True), sig.encode("ascii"), trust)
        except Exception:  # noqa: BLE001 — an unparseable token is not a timestamp, as the service treats it
            return None, None
    return None, None


def _token(der: bytes, target: bytes, trust: TrustStore) -> tuple[SignatureTimestampInfo, Optional[datetime]]:
    signed = cms.ContentInfo.load(der)["content"]
    info = signed["encap_content_info"]
    if info["content_type"].native != "tst_info" or len(signed["signer_infos"]) != 1:  # RFC 3161 §2.4.2: one signer
        raise ValueError("not a timestamp token")
    tst_bytes = bytes(info["content"])  # the eContent octets: what message-digest covers (RFC 5652 §5.4)
    tst = tsp.TSTInfo.load(tst_bytes)
    if not _GEN_TIME.fullmatch(tst["gen_time"].contents):
        raise ValueError("genTime is not DER")
    gen_time: datetime = tst["gen_time"].native
    signer_info = signed["signer_infos"][0]
    certs: list[bytes] = []
    for c in signed["certificates"] if signed["certificates"] else []:
        try:
            der_c = c.chosen.dump()
            _load(der_c)
            certs.append(der_c)
        except Exception:  # noqa: BLE001 — an unreadable member of the set is not path material
            pass
    tsa_der = _tsa_cert(signer_info, certs)
    tsa = _load(tsa_der) if tsa_der else None

    imprint = tst["message_imprint"]
    alg = _HASHES.get(imprint["hash_algorithm"]["algorithm"].dotted)
    covers = alg is not None and hashlib.new(alg, target).digest() == imprint["hashed_message"].native
    token_ok = tsa is not None and _only_timestamping(tsa) and _cms_valid(signer_info, tst_bytes, tsa, tsa_der) \
        and tsa.not_valid_before_utc <= gen_time <= tsa.not_valid_after_utc

    level = "untrusted"
    if token_ok:
        others = [c for c in certs if c != tsa_der]
        if _chain_trust([tsa_der] + others, trust.qualified_tsa_anchors, gen_time, "tsa") == "trusted_chain":
            level = "qualified"
        elif _chain_trust([tsa_der] + others, trust.tsa_anchors, gen_time, "tsa") == "trusted_chain":
            level = "trusted_chain"
    name = None
    if tsa_der is not None:
        subject = _name(tsa_der, "subject")
        name = _common_name(subject) or _rfc4514(subject)
    valid = bool(token_ok and covers)
    # Only a clock the caller trusts says when a signature existed (§4): anyone can mint a token and date it.
    return SignatureTimestampInfo(_time(gen_time), name, valid, level), \
        gen_time if valid and level in _TRUSTED_TIME else None


def _tsa_cert(signer_info: Any, certs: list[bytes]) -> Optional[bytes]:
    """The certificate the signer identifier names: issuer bytes and serial number, or subject key identifier."""
    sid = signer_info["sid"]
    for der in certs:
        c = asn1_x509.Certificate.load(der)
        if sid.name == "issuer_and_serial_number":
            if c.issuer.dump() == sid.chosen["issuer"].dump() and c.serial_number == sid.chosen["serial_number"].native:
                return der
        elif c.key_identifier == sid.chosen.native:
            return der
    return None


def _only_timestamping(cert: Any) -> bool:
    """RFC 3161 §2.3: a critical extended key usage with id-kp-timeStamping and no other purpose."""
    x509 = _crypto()[0]
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except Exception:  # noqa: BLE001 — absent, or extensions that cannot be read
        return False
    return eku.critical and [u.dotted_string for u in eku.value] == [_TIMESTAMPING]


def _cms_valid(signer_info: Any, content: bytes, tsa: Any, tsa_der: bytes) -> bool:
    """RFC 5652 §5.4–§5.6 and §11 for a token: content-type, message-digest and the signing certificate (RFC 3161
    §2.4.2: ESSCertID, or ESSCertIDv2 of RFC 5816) each once with one value, one hash for the digest and the
    signature, and the signature over the attributes' DER SET."""
    attrs = signer_info["signed_attrs"]
    if not isinstance(attrs, cms.CMSAttributes) or not len(attrs):
        return False
    by_type: dict = {}
    for a in attrs:
        kind = a["type"].native
        if kind in ("content_type", "message_digest", "signing_certificate", "signing_certificate_v2") \
                and (kind in by_type or len(a["values"]) != 1):
            return False
        by_type.setdefault(kind, a["values"])
    digest_alg = signer_info["digest_algorithm"]["algorithm"].native
    if digest_alg not in _SHA2:
        return False
    if "content_type" not in by_type or by_type["content_type"][0].native != "tst_info":
        return False
    if "message_digest" not in by_type or by_type["message_digest"][0].native != hashlib.new(digest_alg, content).digest():
        return False
    if not _ess_matches(by_type, tsa_der):
        return False
    sig_alg = signer_info["signature_algorithm"]
    kind = sig_alg.signature_algo
    try:
        hash_name = sig_alg.hash_algo
    except ValueError:  # rsaEncryption names no hash: the signer's digest algorithm is the one
        hash_name = digest_alg
    if hash_name != digest_alg or kind not in ("rsassa_pkcs1v15", "rsassa_pss", "ecdsa"):
        return False
    try:
        if kind == "rsassa_pss" and not _pss_ok(sig_alg, hash_name):
            return False
    except Exception:  # noqa: BLE001
        return False
    signed_bytes = b"\x31" + attrs.dump()[1:]  # the SET OF encoding, not the [0] IMPLICIT one (RFC 5652 §5.4)
    return _key_verifies(tsa.public_key(), kind, hash_name, signer_info["signature"].native, signed_bytes)


def _ess_matches(by_type: Mapping[str, Any], tsa_der: bytes) -> bool:
    if "signing_certificate_v2" in by_type:
        cert_id = by_type["signing_certificate_v2"][0]["certs"][0]
        alg = cert_id["hash_algorithm"]["algorithm"].native
        return alg in _SHA2 and hashlib.new(alg, tsa_der).digest() == cert_id["cert_hash"].native
    if "signing_certificate" in by_type:
        return hashlib.sha1(tsa_der).digest() == by_type["signing_certificate"][0]["certs"][0]["cert_hash"].native  # noqa: S324
    return False
