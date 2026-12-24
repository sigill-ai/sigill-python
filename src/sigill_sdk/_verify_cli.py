# Licensed to Sigill under the Apache License, Version 2.0.
# SPDX-License-Identifier: Apache-2.0
"""``sigill-verify-run``: verify an agent run bundle on this machine (``spec/agent-local-verification-v1.md`` §6).
No network access, no API key."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sigill_sdk._agent_profiles import signature_sha256
from sigill_sdk._agent_types import AgentRunBundle, AgentRunBundleFormatError
from sigill_sdk._agent_verify import AgentRunVerificationResult, verify_agent_run
from sigill_sdk._local_verify import TrustStore, _header, _hex, _x5c, local_verifier

NAME = "sigill-verify-run"
EXIT = {"run_finalized": 0, "run_invalid": 1, "run_open": 3}
"""0 finalized, intact and from signers and timestamp authorities the caller trusts · 1 invalid, not trusted, or a
supplied file matches nothing · 2 unreadable input or usage · 3 valid and trusted so far, but the run was never closed."""
_NO_SIGNER_TRUST = ("A signing certificate does not chain to a certificate in --trust (and is not a valid pinned "
                    "one): the run does not establish who produced it.")
_BAD_EVALUATION = ("A Control Evaluation in the bundle does not verify, so its signer is not established: remove it "
                   "or supply an intact one.")
_NO_TSA_TRUST = ("A timestamp is from an authority in neither --tsa-trust nor --qualified-tsa-trust: it does not "
                 "establish when the run was sealed.")


_AT = re.compile(r"(\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d)(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})")


def _instant(text: str) -> datetime:
    """An RFC 3339 time with Z or an offset (§8): an instant, never a reading of this machine's clock zone."""
    m = _AT.fullmatch(text)
    if m is None:
        raise ValueError("--at needs an RFC 3339 time with Z or an offset, e.g. 2026-12-13T12:00:00Z")
    if not 1970 <= int(text[:4]) <= 9998:
        raise ValueError("--at: the year must be between 1970 and 9998")
    if m.group(3) != "Z" and (int(m.group(3)[4:]) > 59 or int(m.group(3)[1:3]) * 60 + int(m.group(3)[4:]) > 14 * 60):
        raise ValueError("--at: the offset must be between -14:00 and +14:00")
    fraction = "." + m.group(2)[1:].ljust(6, "0") if m.group(2) else ""
    return datetime.fromisoformat(m.group(1) + fraction + ("+00:00" if m.group(3) == "Z" else m.group(3)))


def _entries(bundle: AgentRunBundle) -> list:
    """Every signature entry of the bundle, in General or Flattened serialization (common rules §2)."""
    out: list = []
    for a in [bundle.control_artifact, *bundle.artifacts, *bundle.evaluations]:
        sig = a.signature if a is not None and isinstance(a.signature, dict) else {}
        entries = sig.get("signatures") if isinstance(sig.get("signatures"), list) else [sig] if "protected" in sig else []
        out += [e for e in entries if isinstance(e, dict)]
    return out


def _pinned(bundle: AgentRunBundle, pins: set) -> list:
    """The certificates of the bundle that ``--expected-signer`` names, as DER."""
    found: list = []
    for e in _entries(bundle):
        x5c = _x5c(_header(e) or {})
        if x5c and base64.urlsafe_b64encode(hashlib.sha256(x5c[0]).digest()).rstrip(b"=").decode() in pins \
                and x5c[0] not in found:
            found.append(x5c[0])
    return found


def _plain(text: str) -> str:
    """Text from certificates and bundles is printed, never interpreted: control and format characters (line
    breaks, escape sequences, direction overrides) are shown as escapes."""
    return "".join(ch if ch.isprintable() else f"\\u{ord(ch):04x}" for ch in text)


def _signed_digests(bundle: AgentRunBundle) -> dict[str, list[str]]:
    """SHA-256 hex → the URIs the bundle's signatures sign with it."""
    out: dict[str, list[str]] = {}
    for e in _entries(bundle):
        sd = (_header(e) or {}).get("sigD")
        if isinstance(sd, dict) and isinstance(sd.get("pars"), list) and isinstance(sd.get("hashV"), list):
            for uri, h in zip(sd["pars"], sd["hashV"]):
                if isinstance(uri, str) and _hex(h) and uri not in out.setdefault(_hex(h), []):
                    out[_hex(h)].append(uri)
    return out


def _report(r: AgentRunVerificationResult, unmatched: list[str], untrusted: list[str]) -> dict:
    failed = r.verdict == "run_invalid" or bool(unmatched or untrusted)
    return {
        "result": "failed" if failed else "open" if r.verdict == "run_open" else "ok",
        "verdict": r.verdict, "checks": r.checks, "binding": r.binding, "findings": r.findings, "warnings": r.warnings,
        "notes": r.notes, "agentId": r.agent_id, "agentVersion": r.agent_version, "correlationId": r.correlation_id,
        "disposition": r.disposition, "signer": r.signer, "organisationMark": r.organisation_mark, "fingerprint": r.fingerprint,
        "certificates": [{"subject": c.subject, "issuer": c.issuer, "notAfter": c.not_after, "trust": c.trust}
                         for c in r.certificates],
        "events": len(r.artifacts), "missingSeqs": r.missing_seqs,
        "payloadsMatchingNothing": unmatched,
        "trustFindings": untrusted,
        "revocation": "not_checked",
        "scope": r.scope,
    }


def _text(rep: dict) -> str:
    lines = ["Result:  " + {"ok": "OK", "open": "OPEN (the run was never closed)", "failed": "FAILED"}[rep["result"]],
             f"Verdict: {rep['verdict']}",
             "Checks:  " + ", ".join(f"{k} {v}" for k, v in rep["checks"].items()),
             f"Run:     {rep['correlationId']} · agent {rep['agentId']} {rep['agentVersion'] or ''} · "
             f"{rep['events']} events · ended {rep['disposition'] or 'not at all'}"]
    lines += [f"Signer:  {c['subject']} (issued by {c['issuer']}; trust: {c['trust']})" for c in rep["certificates"]]
    lines += [f"FINDING: {f}" for f in rep["findings"]]
    lines += [f"FINDING: the supplied file {p} matches no object the run signed." for p in rep["payloadsMatchingNothing"]]
    lines += [f"FINDING: {f}" for f in rep["trustFindings"]]
    lines += [f"Warning: {w}" for w in rep["warnings"]]
    lines += ["Revocation was not checked: no OCSP or CRL is fetched or read.", "", rep["scope"]]
    return "\n".join(_plain(line) for line in lines)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(prog=NAME, description="Verify an agent run bundle offline, against your own trust anchors.")
    p.add_argument("bundle", help="the run bundle (JSON)")
    p.add_argument("--trust", required=True, help="PEM file: the certificates you trust to have issued the signer's")
    p.add_argument("--tsa-trust", help="PEM file: the timestamp authorities you trust")
    p.add_argument("--qualified-tsa-trust", help="PEM file: timestamp authorities you took from the EU trusted lists")
    p.add_argument("--payload", action="append", default=[], metavar="[URI=]FILE",
                   help="content to check against its signed digest; without URI= the file is matched by its digest")
    p.add_argument("--expected-signer", action="append", metavar="X5T", help="x5t#S256 of a certificate the run must be sealed with")
    p.add_argument("--at", help="the verification time, RFC 3339 with Z or an offset (default: now): certificates without a trusted "
                        "timestamp of their own are judged at it")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    args = p.parse_args(argv)

    try:
        def read(path: Optional[str]) -> bytes:  # an option that is given names a file, also when given as ""
            return Path(path).read_bytes() if path is not None else b""
        trust = TrustStore.from_pem(read(args.trust), read(args.tsa_trust), read(args.qualified_tsa_trust))
        for path, anchors in ((args.trust, trust.signer_anchors), (args.tsa_trust, trust.tsa_anchors),
                              (args.qualified_tsa_trust, trust.qualified_tsa_anchors)):
            if path is not None and not anchors:
                raise ValueError(f"{path!r} holds no certificate")
        at = _instant(args.at) if args.at is not None else datetime.now(timezone.utc)
        bundle = AgentRunBundle.parse(Path(args.bundle).read_text(encoding="utf-8"))
        # A pin lists the certificate itself (§8): it is then trusted like any anchor, within its validity.
        trust = TrustStore(tuple(trust.signer_anchors) + tuple(_pinned(bundle, {p.split(".")[0] for p in args.expected_signer or []})),
                           trust.tsa_anchors, trust.qualified_tsa_anchors)
        by_digest = _signed_digests(bundle)
        payloads, unmatched = dict(bundle.payloads), []
        for spec in args.payload:
            uri, sep, path = spec.partition("=")
            if sep and uri and not Path(spec).exists():
                payloads[uri] = Path(path).read_bytes()
                continue
            data = Path(spec).read_bytes()
            uris = by_digest.get(hashlib.sha256(data).hexdigest())
            if not uris:
                unmatched.append(spec)
            for u in uris or []:
                payloads[u] = data
    except (OSError, ValueError, AgentRunBundleFormatError, ImportError) as ex:
        print(f"{NAME}: {_plain(str(ex))}", file=sys.stderr)
        return 2

    verdicts, evaluations = [], []
    local = local_verifier(trust, at=at)
    evaluation_ids = {signature_sha256(e.signature) for e in bundle.evaluations}

    def recording(signature: dict, digests: dict):
        verdict = local(signature, digests)
        (evaluations if signature_sha256(signature) in evaluation_ids else verdicts).append(verdict)
        return verdict
    result = verify_agent_run(bundle.with_payloads(payloads), recording, expected_signers=args.expected_signer)
    # Exit 0 is a statement about trust as well as integrity (§8): a run anyone could have made must not pass.
    untrusted = []
    stamped = [v for v in verdicts if v.timestamp is not None and v.timestamp.signature_valid
               and v.timestamp.trust in ("trusted_chain", "qualified")]
    # In a finalized run the run's signer is judged where a trusted clock saw it sign. The Control Artifact and the
    # events without a timestamp of their own are sealed by the same certificate (common rules §3) and bound by
    # the chain between the Control Artifact's timestamp and run_end's, so a run stays verifiable after its
    # certificate has expired. An evaluation may have a signer of its own and is outside that chain: each is judged.
    judged = (stamped if result.verdict == "run_finalized" and stamped else verdicts) + evaluations
    if any(v.certificate is None or v.certificate.trust != "trusted_chain" for v in judged):
        untrusted.append(_NO_SIGNER_TRUST)
    if any(v.timestamp is not None and v.timestamp.signature_valid
           and v.timestamp.trust not in ("trusted_chain", "qualified") for v in verdicts + evaluations):
        untrusted.append(_NO_TSA_TRUST)
    # Every evaluation is accounted for: one the run verifier refuses before its signature is looked at never
    # reaches the signature verifier, and must not pass for want of a verdict.
    if len(evaluations) != len(bundle.evaluations) or any(not e.valid for e in result.evaluations):
        untrusted.append(_BAD_EVALUATION)
    rep = _report(result, unmatched, untrusted)
    print(json.dumps(rep, indent=2) if args.json else _text(rep))
    return 1 if unmatched or untrusted else EXIT.get(result.verdict, 1)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
