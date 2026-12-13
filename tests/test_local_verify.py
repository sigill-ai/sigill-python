# Licensed to Sigill under the Apache License, Version 2.0.
# SPDX-License-Identifier: Apache-2.0
"""Agent Local Verification v1 (spec/agent-local-verification-v1.md): the verifier that needs no service."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
from datetime import datetime, timezone
from pathlib import Path

import jcs
import pytest
from asn1crypto import cms

from sigill_sdk import AgentRunBundle, TrustStore, local_verifier, verify_agent_run
from sigill_sdk._agent_profiles import _b64u_decode
from sigill_sdk._verify_cli import main as cli

REPO = Path(__file__).resolve().parents[1]
VECTORS = REPO / "spec" / "test-vectors" / "17-local-verification"
REAL = REPO / "spec" / "test-vectors" / "10-agent-controlled-run" / "artifacts"
SIGNATURES = json.loads((VECTORS / "signatures.json").read_text(encoding="utf-8"))
RUNS = json.loads((VECTORS / "runs.json").read_text(encoding="utf-8"))


def _store(trust: dict) -> TrustStore:
    def read(key: str) -> bytes:
        return (VECTORS / trust[key]).read_bytes() if trust.get(key) else b""
    return TrustStore.from_pem(read("signer"), read("tsa"), read("qualifiedTsa"))


def _at(case: dict) -> datetime:
    return datetime.fromisoformat(case["at"].replace("Z", "+00:00"))


def _shape(v) -> dict:
    return {
        "signatureValid": v.signature_valid, "complete": v.complete, "objects": [list(o) for o in v.objects],
        "missing": v.missing, "unreferenced": v.unreferenced, "pqc": v.pqc,
        "certificate": None if v.certificate is None else {
            "subject": v.certificate.subject, "issuer": v.certificate.issuer, "notAfter": v.certificate.not_after,
            "trust": v.certificate.trust},
        "timestamp": None if v.timestamp is None else {
            "genTime": v.timestamp.gen_time, "tsaName": v.timestamp.tsa_name,
            "signatureValid": v.timestamp.signature_valid, "trust": v.timestamp.trust},
    }


def test_vectors_are_all_present() -> None:
    assert (len(SIGNATURES), len(RUNS)) == (60, 12)


@pytest.mark.parametrize("case", SIGNATURES, ids=[c["name"] for c in SIGNATURES])
def test_signature_vector(case: dict) -> None:
    verdict = local_verifier(_store(case["trust"]), at=_at(case))(case["signature"], case["digests"])
    assert _shape(verdict) == case["expected"], verdict.error
    assert (verdict.error is None) == verdict.signature_valid  # an invalid signature always says why


@pytest.mark.parametrize("case", RUNS, ids=[c["name"] for c in RUNS])
def test_run_vector(case: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_network(*_a, **_k):
        raise AssertionError("local verification opened a socket")
    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)

    result = verify_agent_run(AgentRunBundle.parse(case["bundle"]), local_verifier(_store(case["trust"]), at=_at(case)))
    expected = case["expected"]
    assert result.verdict == expected["verdict"], result.findings
    for check, state in expected["checks"].items():
        assert result.checks[check] == state, (check, result.findings)
    for f in expected["findingsContain"]:
        assert any(f in x for x in result.findings), result.findings
    if result.verdict != "run_invalid":
        assert result.findings == []
    for w in expected.get("warningsContain", []):
        assert any(w in x for x in result.warnings), result.warnings


# ── Seals the Sigill service issued (vector 10), with tokens from three public TSAs ──

def _real(path: Path) -> tuple[dict, dict, TrustStore]:
    """An artifact of vector 10, its digests, and a trust store made of the certificates the evidence itself
    carries. That store proves nothing about who signed; these tests are about the cryptography."""
    artifact = json.loads(path.read_text(encoding="utf-8"))
    entry = artifact["signature"]["signatures"][0]
    header = json.loads(_b64u_decode(entry["protected"]))
    digests = {p: _b64u_decode(h).hex() for p, h in zip(header["sigD"]["pars"], header["sigD"]["hashV"])}
    digests[header["sigD"]["pars"][0]] = hashlib.sha256(jcs.canonicalize(artifact["envelope"])).hexdigest()
    tsa: list[bytes] = []
    for component in entry.get("header", {}).get("etsiU", []):
        tst = json.loads(_b64u_decode(component)).get("sigTst")
        if tst:
            token = cms.ContentInfo.load(base64.b64decode(tst["tstTokens"][0]["val"]))
            tsa = [c.chosen.dump() for c in token["content"]["certificates"]]
    return artifact, digests, TrustStore([base64.b64decode(header["x5c"][-1])], tsa)


REAL_ARTIFACTS = sorted(REAL.glob("*.json"))


@pytest.mark.parametrize("path", REAL_ARTIFACTS, ids=[p.name for p in REAL_ARTIFACTS])
def test_seal_issued_by_the_service_verifies_locally(path: Path) -> None:
    artifact, digests, trust = _real(path)
    v = local_verifier(trust, at=datetime(2026, 12, 13, tzinfo=timezone.utc))(artifact["signature"], digests)
    assert v.signature_valid and v.complete, v.error
    assert v.certificate.trust == "trusted_chain"
    assert v.timestamp is not None and v.timestamp.signature_valid and v.timestamp.trust == "trusted_chain"


def test_seal_issued_by_the_service_fails_when_anything_changes() -> None:
    artifact, digests, trust = _real(REAL_ARTIFACTS[0])
    verify = local_verifier(trust, at=datetime(2026, 12, 13, tzinfo=timezone.utc))
    entry = artifact["signature"]["signatures"][0]

    envelope_ref = next(iter(digests))
    assert not verify(artifact["signature"], dict(digests, **{envelope_ref: "00" * 32})).complete

    signature = entry["signature"]
    entry["signature"] = ("B" if signature[0] == "A" else "A") + signature[1:]
    changed = verify(artifact["signature"], digests)
    assert not changed.signature_valid
    # The token stamped the original signature value, so it no longer covers this one.
    assert changed.timestamp is not None and not changed.timestamp.signature_valid


def test_nothing_is_trusted_that_the_caller_did_not_list() -> None:
    artifact, digests, _ = _real(REAL_ARTIFACTS[0])
    v = local_verifier(TrustStore([]), at=datetime(2026, 12, 13, tzinfo=timezone.utc))(artifact["signature"], digests)
    assert v.signature_valid and v.certificate.trust != "trusted_chain" and v.timestamp.trust == "untrusted"


def test_at_must_name_an_instant() -> None:
    with pytest.raises(ValueError):
        local_verifier(TrustStore([]), at=datetime(2026, 12, 13))


def test_malformed_input_is_a_verdict_not_an_exception() -> None:
    verify = local_verifier(TrustStore([]))
    for junk in ({}, {"signatures": "x"}, {"signatures": [{"protected": "!!", "signature": 5}]}, {"protected": 1}):
        v = verify(junk, {})
        assert not v.signature_valid and not v.complete and v.error


# ── sigill-verify-run ───────────────────────────────────────────────────────

def _cli(tmp_path: Path, case: dict, *extra: str) -> list[str]:
    bundle = tmp_path / "run.json"
    bundle.write_text(json.dumps(case["bundle"]), encoding="utf-8")
    return [str(bundle), "--trust", str(VECTORS / case["trust"]["signer"]), "--tsa-trust",
            str(VECTORS / case["trust"]["tsa"]), "--at", case["at"], *extra]


RUN = {r["name"]: r for r in RUNS}


@pytest.mark.parametrize("case", RUNS, ids=[c["name"] for c in RUNS])
def test_cli_exit_code_of_run_vector(case: dict, tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    bundle = tmp_path / "run.json"
    bundle.write_text(json.dumps(case["bundle"]), encoding="utf-8")
    args = [str(bundle), "--at", case["at"], "--json", *case.get("cliArgs", [])]
    for flag, key in (("--trust", "signer"), ("--tsa-trust", "tsa"), ("--qualified-tsa-trust", "qualifiedTsa")):
        if case["trust"].get(key):
            args += [flag, str(VECTORS / case["trust"][key])]
    assert cli(args) == case["cliExit"]
    report = json.loads(capsys.readouterr().out)
    assert report["result"] == ("ok" if case["cliExit"] == 0 else "failed")
    assert report["verdict"] == case["expected"]["verdict"] and report["revocation"] == "not_checked"


def test_cli_does_not_pass_a_run_anyone_could_have_made(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    """Consistent, finalized, and sealed by nobody the caller listed: exit 1, and the report says why."""
    assert cli(_cli(tmp_path, RUN["04-run-anyone-could-have-made"])) == 1
    out = capsys.readouterr().out
    assert out.startswith("Result:  FAILED") and "Verdict: run_finalized" in out
    assert "does not chain to a certificate in --trust" in out and "neither --tsa-trust nor" in out


def test_cli_fails_a_changed_run(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    assert cli(_cli(tmp_path, RUN["02-run-one-character-changed"])) == 1
    out = capsys.readouterr().out
    assert out.startswith("Result:  FAILED") and "Verdict: run_invalid" in out


def test_cli_prints_certificate_text_as_text(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    from sigill_sdk._verify_cli import _plain
    assert _plain("CN=Seal\r\x1b[8m\u202e") == "CN=Seal\\u000d\\u001b[8m\\u202e"


def test_cli_needs_a_certificate_in_trust(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    empty = tmp_path / "empty.pem"
    empty.write_text("", encoding="utf-8")
    args = _cli(tmp_path, RUN["01-run-verifies-offline"])
    args[args.index("--trust") + 1] = str(empty)
    assert cli(args) == 2
    not_pem = tmp_path / "readme.md"
    not_pem.write_text("# not a certificate", encoding="utf-8")
    args[args.index("--trust") + 1] = str(not_pem)
    assert cli(args) == 2
    assert cli(_cli(tmp_path, RUN["01-run-verifies-offline"], "--payload", "=x")) == 2
    # An option given as "" is given: never read as "omitted".
    for option in ("--trust", "--tsa-trust", "--qualified-tsa-trust", "--at"):
        args = _cli(tmp_path, RUN["01-run-verifies-offline"])
        if option in args:
            args[args.index(option) + 1] = ""
        else:
            args += [option, ""]
        assert cli(args) == 2, option
    # An option that is given must hold a certificate; a time must be RFC 3339 with Z or an offset (§8).
    assert cli(_cli(tmp_path, RUN["01-run-verifies-offline"], "--qualified-tsa-trust", str(empty))) == 2
    for at in ("2026-12-13T12:00:00", "2026-12-13T12:00:00+0000", "December 13, 2026 12:00:00Z", "2026-12-13Z",
               "2026-12-13T12:00:00z", "2026-12-13T12:00:00Z\n", "2026-12-13T12:00:00+00:60",
               "2026-12-13T12:00:00+15:00", "2026-12-13T12:00:00-14:01", "2026-12-13T24:00:00Z",
               "0001-01-01T00:00:00+14:00", "2026-12-13T12:60:00Z", "2026-02-30T12:00:00Z"):
        args = _cli(tmp_path, RUN["01-run-verifies-offline"])
        args[args.index("--at") + 1] = at
        assert cli(args) == 2, at
    args = _cli(tmp_path, RUN["01-run-verifies-offline"])
    args[args.index("--at") + 1] = "2026-12-13T13:00:00.5+01:00"
    assert cli(args) == 0


def test_cli_error_text_is_escaped(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"format": "x\x1b[2J\u202e\nResult:  OK"}), encoding="utf-8")
    assert cli([str(bad), "--trust", str(VECTORS / "trust" / "signer-anchors.pem")]) == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\u202e" not in err and err.count("\n") == 1


def test_cli_checks_a_supplied_file_by_its_digest(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    """The auditor holds the voucher, not its URI: the file is matched by digest, and one changed character fails."""
    first = RUN["01-run-verifies-offline"]
    digests_only = dict(first, bundle={k: v for k, v in first["bundle"].items() if k != "payloads"})
    voucher = tmp_path / "voucher.json"
    voucher.write_bytes(b'{"voucher":4471,"amount":"1250.00"}')
    assert cli(_cli(tmp_path, digests_only, "--payload", str(voucher))) == 0
    capsys.readouterr()

    voucher.write_bytes(b'{"voucher":4471,"amount":"1250.01"}')
    assert cli(_cli(tmp_path, digests_only, "--payload", str(voucher))) == 1
    assert "matches no object the run signed" in capsys.readouterr().out


def test_cli_unreadable_input_is_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    assert cli([str(tmp_path / "missing.json"), "--trust", str(VECTORS / "trust" / "signer-anchors.pem")]) == 2
    (tmp_path / "bad.json").write_text("{", encoding="utf-8")
    assert cli([str(tmp_path / "bad.json"), "--trust", str(VECTORS / "trust" / "signer-anchors.pem")]) == 2
    assert "sigill-verify-run:" in capsys.readouterr().err


def test_the_whole_run_the_service_sealed_verifies_locally() -> None:
    """Vector 10 as one bundle. The existing profile-layer test has to assume its signatures; here they are checked."""
    from sigill_sdk import AgentRunArtifact
    vector = REAL.parent

    def load(f: Path) -> AgentRunArtifact:
        a = json.loads(f.read_text(encoding="utf-8"))
        return AgentRunArtifact(a["envelope"], a["signature"], {})
    payloads = {uri: (vector / path).read_bytes()
                for uri, path in json.loads((vector / "objects.json").read_text(encoding="utf-8")).items()}
    bundle = AgentRunBundle(
        None,
        load(next(f for f in REAL_ARTIFACTS if "control-artifact" in f.name)),
        [load(f) for f in REAL_ARTIFACTS if f.name.endswith(".agent-execution.json")],
        [load(f) for f in REAL_ARTIFACTS if f.name.endswith(".control-evaluation.json")],
        payloads)
    stores = [_real(f)[2] for f in REAL_ARTIFACTS]
    trust = TrustStore([a for s in stores for a in s.signer_anchors], [a for s in stores for a in s.tsa_anchors])

    r = verify_agent_run(bundle, local_verifier(trust, at=datetime(2026, 12, 13, tzinfo=timezone.utc)))
    expected = json.loads((vector / "expected-result.json").read_text(encoding="utf-8"))
    assert r.verdict == expected["runVerdict"], r.findings
    assert set(r.checks.values()) == {"ok"}, r.checks
    # The vector predates the signed timestamp policy and has its own warnings; none may be about trust.
    assert not any("trust" in w.lower() for w in r.warnings), r.warnings
    assert r.evaluations[0].valid and r.evaluations[0].overall == expected["evaluations"][0]["overall"]
