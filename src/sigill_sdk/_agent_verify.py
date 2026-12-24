# Licensed to Sigill under the Apache License, Version 2.0.
# SPDX-License-Identifier: Apache-2.0
"""Agent Evidence Profiles v1 — verify a controlled agent run (common rules §8).

The envelopes are read locally; each artifact's signature is checked over
digests only, by the supplied :data:`BlindObjectsVerifier`. Mirrors the .NET
SDK one-to-one: same checks, same findings, same verdicts.
"""

from __future__ import annotations

import json
import re
from types import MappingProxyType
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Callable, Mapping, Optional, Sequence

from sigill_sdk._agent_profiles import (
    BUNDLE_FORMAT,
    CONTROL_ARTIFACT_CONTENT_TYPE,
    CONTROL_ARTIFACT_SCHEMA,
    CONTROL_EVALUATION_CONTENT_TYPE,
    EXECUTION_EVIDENCE_CONTENT_TYPE,
    _b64u_decode,
    _content_type_problem,
    _evaluation_schema_for,
    _execution_schema_for,
    _layout_problem,
    _format_time,
    _int,
    _is_i_json,
    _is_i_json_strict,
    _obj,
    _str,
    _TimestampCoverage,
    utf16_key,
    signature_sha256,
    is_expected_signer,
    organisation_mark_of,
    signer_of,
)
from sigill_sdk._agent_policy import POLICY_CONTROL_SET_CONTENT_TYPE, AgentPolicy, _build_facts
from sigill_sdk._agent_policy import _parse as _parse_control_set
from sigill_sdk._agent_types import (
    AgentRunArtifact,
    AgentRunBundle,
    AgentTimestampPolicy,
    ControlResult,
)
from sigill_sdk._canonical import canonicalize, hash_bytes
from sigill_sdk._errors import SigillError
from sigill_sdk._policy_engine import PolicyEngine, PolicyEngineError
from sigill_sdk._schema import _json_equal, parse_date_time, validate_profile
from sigill_sdk._references import LEGACY_DIAGNOSTIC, LEGACY_REFERENCE, digest_key_for, is_reserved, strict_envelope_reference

SCOPE = (
    "run_finalized means: the control basis was sealed before the first event, all recorded events are unchanged "
    "since run_end was timestamped and are in the recorded order, and the run was closed under one signer; a Control "
    "Evaluation's result is the named verifier's claim against the pre-sealed control set. It does not establish "
    "that every event was captured, that producer-claimed event times are true, that no other run took place, that "
    "the verifier measured correctly, or — unless expected signers were given — who produced the run. Events without "
    "a timestamp could have been rewritten by anyone able to seal with the run's certificate until run_end was "
    "timestamped."
)
"""What a verdict does and does not establish. Show it next to the verdict."""

_MAX_MISSING_LISTED = 64
_SEAL_TIME_ALLOWANCE = timedelta(seconds=6)  # 5 s skew + up to 1 s TSA accuracy
_TRUSTED_CHAINS = ("trusted_chain", "platform")
_TRUSTED_TSA = ("trusted_chain", "qualified")
_DISPOSITIONS = ("completed", "failed", "aborted")


# ── The blind signature verdict ─────────────────────────────────────────────

@dataclass(frozen=True)
class SignatureTimestampInfo:
    """The signature timestamp of one artifact. ``trust`` is the signature service's verdict on the TSA:
    trusted_chain | qualified (trusted) | untrusted | unknown, or None when the service does not report it."""

    gen_time: Optional[str]
    tsa_name: Optional[str]
    signature_valid: bool
    trust: Optional[str] = None


@dataclass(frozen=True)
class SignerCertificateInfo:
    """The signer certificate of one artifact. ``trust`` is the signature
    service's chain verdict: trusted_chain | platform | valid_untrusted_chain | self_signed | …"""

    subject: str
    issuer: str
    not_after: str
    trust: str
    shared: bool = False
    """The service says that several organisations seal with this certificate (common rules §3.1)."""


@dataclass(frozen=True)
class BlindObjectsVerdict:
    """The cryptographic verdict over one multi-object signature."""

    signature_valid: bool
    complete: bool
    objects: list[tuple[str, bool]]
    """(uri, hash_match) per signed URI, including the envelope reference (``sigD.pars[0]``)."""
    missing: list[str] = field(default_factory=list)
    unreferenced: list[str] = field(default_factory=list)
    timestamp: Optional[SignatureTimestampInfo] = None
    certificate: Optional[SignerCertificateInfo] = None
    error: Optional[str] = None
    pqc: str = "absent"
    """The hybrid (ML-DSA) dimension: absent | verified | failed | not_checked."""

    @classmethod
    def from_verify_objects_response(cls, response: Mapping[str, Any]) -> "BlindObjectsVerdict":
        """Maps the ``objects`` member of a ``/seal/verify-objects`` response."""
        r = _obj(response.get("objects")) or {}
        underlying = _obj(r.get("underlying")) or {}
        ts = cert = None
        if isinstance(underlying.get("timestamp"), dict):
            t = underlying["timestamp"]
            ts = SignatureTimestampInfo(_str(t.get("genTime")), _str(t.get("tsaName")), t.get("signatureValid") is True,
                                        _str(t.get("trust")))
        if isinstance(underlying.get("certificate"), dict):
            c = underlying["certificate"]
            cert = SignerCertificateInfo(_str(c.get("subject")) or "", _str(c.get("issuer")) or "",
                                         _str(c.get("notAfter")) or "",
                                         # the service's chain verdict; older services only report isSelfSigned
                                         _str(c.get("trust"))
                                         or ("self_signed" if c.get("isSelfSigned") is True else "issuer_distinct"),
                                         c.get("shared") is True)
        return cls(
            signature_valid=r.get("signatureValid") is True,
            complete=r.get("complete") is True,
            objects=[(_str(o.get("par")) or "", o.get("hashMatch") is True)
                     for o in r.get("objects") or [] if isinstance(o, dict)],
            missing=[m for m in r.get("missing") or [] if isinstance(m, str)],
            unreferenced=[u for u in r.get("unreferenced") or [] if isinstance(u, str)],
            timestamp=ts,
            certificate=cert,
            error=_str(r.get("error")),
            pqc=_str(r.get("pqc")) or "absent",
        )


BlindObjectsVerifier = Callable[[dict, Mapping[str, str]], BlindObjectsVerdict]
"""Checks one artifact's signature over the supplied digests (v2 §7). Only
digests are passed; the default is the blind ``POST /seal/verify-objects``
endpoint (:func:`remote_verifier`)."""


def remote_verifier(client: Any) -> BlindObjectsVerifier:
    """The blind ``POST /seal/verify-objects`` endpoint as a :data:`BlindObjectsVerifier`.

    It verifies each signature against ``x5c[0]`` of the protected header that
    names the signer, which §3 requires of any verifier plugged in here. Only
    SHA-256 digests are sent, so a hybrid (ML-DSA) seal reports ``pqc:
    not_checked`` and fails ``signatures``; the recorder never requests one."""
    def verify(signature: dict, digests: Mapping[str, str]) -> BlindObjectsVerdict:
        return BlindObjectsVerdict.from_verify_objects_response(client.verify_object_hashes(signature, digests).raw)
    return verify


# ── Results ─────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class AgentObjectVerdict:
    """Per-object outcome within one artifact."""

    uri: str
    role: str
    content_type: Optional[str]
    size_bytes: Optional[int]
    hash_hex: str
    signed: bool
    retained: bool
    hash_match: bool


@dataclass(frozen=True)
class AgentStepVerdict:
    """Per-event outcome."""

    seq: int
    step_type: str
    evidence_id: Optional[str] = None
    prev_signature_sha256: Optional[str] = None
    signature_sha256: Optional[str] = None
    actor_id: Optional[str] = None
    actor_version: Optional[str] = None
    event_time: Optional[str] = None
    consequential: bool = False
    timestamp_declared: Optional[str] = None
    signature_valid: bool = False
    signer: Optional[str] = None
    timestamp_required: bool = False
    timestamp_present: bool = False
    timestamp_valid: Optional[bool] = None
    timestamp_gen_time: Optional[str] = None
    tsa_name: Optional[str] = None
    objects_complete: bool = False
    chain_link_valid: bool = False
    error: Optional[str] = None
    certificate: Optional[SignerCertificateInfo] = None
    objects: list[AgentObjectVerdict] = field(default_factory=list)


@dataclass(frozen=True)
class AgentRunTimestampSummary:
    """Timestamp coverage of the run (common rules §4)."""

    artifacts: int
    required: int
    present: int
    valid: int
    anchor_valid: bool
    policy: Optional[AgentTimestampPolicy]
    policy_signed: bool


@dataclass(frozen=True)
class AgentControlVerdict:
    """Outcome of the Control Artifact check."""

    present: bool = False
    evidence_id: Optional[str] = None
    signature_sha256: Optional[str] = None
    signature_valid: bool = False
    objects_complete: bool = False
    timestamp_valid: bool = False
    timestamp_gen_time: Optional[str] = None
    signer: Optional[str] = None
    well_formed: bool = False
    bound: bool = False
    """The first event's ``binds.controlArtifactSignatureSha256`` is this artifact's ``signatureSha256``."""
    control_set_id: Optional[str] = None
    control_set_version: Optional[str] = None
    agent_id: Optional[str] = None
    agent_version: Optional[str] = None
    certificate: Optional[SignerCertificateInfo] = None
    objects: list[AgentObjectVerdict] = field(default_factory=list)


@dataclass(frozen=True)
class AgentEvaluationVerdict:
    """One Control Evaluation, reported on its own and never merged into the
    run verdict (common rules §8). ``overall`` and ``controls`` are the
    verifier's claims, unchanged: the SDK evaluates controls only to recompute a policy evaluation's results, with
    the engine given to :func:`verify_agent_run`."""

    evidence_id: Optional[str] = None
    verifier_id: Optional[str] = None
    verifier_version: Optional[str] = None
    subject_bound: bool = False
    """Its ``subject`` names this run's ``run_end`` and Control Artifact."""
    control_set_digest_matches: bool = False
    """Same control set (id, version, URI and digest) as the Control Artifact."""
    baseline_digest_matches: Optional[bool] = None
    """Same baseline (URI and digest) as the Control Artifact; None unless the evaluation carries one."""
    valid: bool = False
    """The one field to read: a valid, timestamped, well-formed evaluation of this run, every object of it
    intact, against the pre-sealed control set (and baseline, when carried). Only then is :attr:`overall`
    the named verifier's claim about this run."""
    signature_valid: bool = False
    """Valid signature over this very envelope, with an established signer (and an expected one, when given)."""
    timestamp_valid: bool = False
    timestamp_gen_time: Optional[str] = None
    objects_complete: bool = False
    well_formed: bool = False
    signer: Optional[str] = None
    certificate: Optional[SignerCertificateInfo] = None
    overall: Optional[str] = None
    controls: list[ControlResult] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    schema_version: Optional[str] = None
    """"1", "2" or "3"."""
    kind: Optional[str] = None
    """v2 and v3: state | policy | attested (``spec/control-evaluation-v2.md``); None for v1."""
    policy_status: Optional[str] = None
    """policy: approved_before_run | approved_after_start | unapproved, as the evaluator states it."""
    policy_state: Optional[str] = None
    """policy: finalized | partial."""
    facts_match: Optional[bool] = None
    """policy: the facts rebuilt from this run's signed events equal the sealed facts byte for byte (§4.5);
    None when not checked."""
    policy_digests_match: Optional[bool] = None
    """policy: approvalScopeDigest and cedarDigest recompute from the sealed control set; None when not checked."""
    results_recomputed: bool = False
    """policy: the per-rule results were recomputed with the Cedar engine given to :func:`verify_agent_run` and
    equal the evaluation's (§4.6). False without an engine; for a non-conforming envelope or controls that are not
    exactly the rule ids; for another engine version, an engine failure or a used-up :data:`RECOMPUTE_BUDGET` (a
    note says so). A request
    the named engine refuses makes the evaluation invalid."""
    enforcement_recomputed: bool = False
    """ControlEvaluation v3: the comparison was ``performed`` and recomputed from the run with the Cedar engine given to
    :func:`verify_agent_run`, which is the core the evaluation names, and equals the evaluation's
    (``spec/control-evaluation-v3.md`` §7). Always False for a ``not_performed`` comparison. Its core-free rules are
    checked either way."""
    enforcement_comparison: Optional[str] = None
    """ControlEvaluation v3: ``performed`` or ``not_performed``, as the evaluation's ``policy.enforcement`` says — only
    when the evaluation is :attr:`valid`; None for an invalid one and for other evaluations. ``not_performed`` is not a
    pass: nothing was compared."""
    enforcement_result: Optional[str] = None
    """ControlEvaluation v3: the comparison's ``result`` (``as_required``, ``let_through``, ``over_enforced``,
    ``not_checkable``, ``pending``) of a :attr:`valid` evaluation; None when it was not performed or the evaluation is
    invalid."""
    sealed_for: Optional[str] = None
    """The role in the seal's ``srAts.claimed`` "sealed for" attribute (§8), e.g.
    ``urn:sigill:role:policy-evaluator``. Meaningful only together with the signer: a shared service
    certificate's operator emits it for its own statements only."""
    qualified_timestamps_required: bool = False
    """policy: the approval requires qualified time across the evidence (§4.7)."""
    qualified_timestamps_met: Optional[bool] = None
    """policy, when required: every timestamp the run and the approval rest on is qualified, as the evaluator
    determined (§4.7); None when not required. The SDK checks the claim's shape and its binding to the approval,
    not the TSAs."""
    supersedes: Optional[str] = None
    """The evidenceId this evaluation supersedes (§6), when it names one."""
    current: bool = True
    """No other valid evaluation of the same kind and control set supersedes it (§6)."""


@dataclass(frozen=True)
class EnforcementFinding:
    """One finding of the ``enforcement`` check (``spec/agent-enforcement-v1.md`` §5)."""

    code: str
    """orphan_result | conflicting_result | executed_after_denial | duplicate_use_id | misplaced_decision |
    unrecorded_halt | continued_after_halt | evidence_version_mismatch."""
    seqs: list[int]
    """The seqs involved."""


@dataclass(frozen=True)
class AgentRunVerificationResult:
    """The run-level result (common rules §8)."""

    verdict: str
    """run_finalized | run_open | run_invalid."""
    checks: dict[str, str]
    """The nine checks (correlation, sequence, chain, envelope, signatures, timestamps, objects, finalization,
    control): ok | warn | bad; a tenth, ``enforcement``, for a ``schemaVersion "4"`` run, and for another run
    when its supplied policy control set gives ``evidence_version_mismatch`` (``spec/agent-enforcement-v1.md`` §5)."""
    binding: str
    """bound | run_only | control_only | unbound."""
    findings: list[str]
    warnings: list[str]
    disposition: Optional[str]
    agent_id: Optional[str]
    agent_version: Optional[str]
    correlation_id: Optional[str]
    missing_seqs: list[int]
    timestamps: AgentRunTimestampSummary
    certificates: list[SignerCertificateInfo]
    control: AgentControlVerdict
    artifacts: list[AgentStepVerdict]
    evaluations: list[AgentEvaluationVerdict]
    fingerprint: Optional[str]
    """Deterministic fingerprint of everything the verdict depends on (§8.2); None when not valid I-JSON."""
    signer: Optional[str] = None
    """The run's signer: ``x5t#S256`` of its signing certificate (§3)."""
    control_sealed_before_run: Optional[bool] = None
    """Seal time, defence in depth (§8): the Control Artifact's timestamp is not later than run_start's."""
    event_times_plausible: Optional[bool] = None
    """No timestamped event claims an eventTime later than its own seal time (with allowance)."""
    model_calls: int = 0
    """Number of ``model_output`` steps in the run (Agent Model Calls v1 §5)."""
    model_calls_with_vendor_refs: int = 0
    """How many of them carry the provider's own identifiers (``step.vendorRefs``). Shape only: that an identifier
    is genuine is confirmed by the provider, never by the verifier."""
    notes: list[str] = field(default_factory=list)
    """Informational notes — the legacy envelope reference diagnostic (AiEvidenceEnvelopeV2 §5.4), and a policy
    evaluation whose results were not recomputed although an engine was given. Never a warning: notes do not affect
    ``verdict``, ``checks`` or ``warnings``."""
    enforcement_findings: list[EnforcementFinding] = field(default_factory=list)
    """The ``enforcement`` check's findings, in the order of Agent Enforcement v1 §5 (each also in :attr:`findings`).
    A verifier does not evaluate the policy: a guard that skipped a due denial or halt is not found here."""
    organisation_mark: Optional[str] = None
    """The organisation mark every artifact of the run carries (§3.1), or None: one organisation among those that share the certificate. To
    accept only that organisation, expect the signer ``f"{signer}.{organisation_mark}"``."""

    @property
    def scope(self) -> str:
        return SCOPE

    @property
    def is_finalized(self) -> bool:
        return self.verdict == "run_finalized"


# ── Typed signed artifact ───────────────────────────────────────────────────

@dataclass
class _SignedObject:
    uri: str
    role: str
    content_type: Optional[str]
    size_bytes: Optional[int]


@dataclass
class _Signed:
    env: dict
    jws: dict
    conformance: list[str]
    """Schema and §1 problems. They fail ``envelope``, never ``signatures``."""
    evidence_id: Optional[str] = None
    correlation_id: Optional[str] = None
    actor_id: Optional[str] = None
    actor_version: Optional[str] = None
    declared_prev: Optional[str] = None
    binds: Optional[str] = None
    timestamp_declared: Optional[str] = None
    seq: Optional[int] = None
    step_type: str = "?"
    event_time: Optional[datetime] = None
    consequential: bool = False
    objects: list[_SignedObject] = field(default_factory=list)


def _parse_signed(envelope: dict, signature: dict, schema_name: str) -> tuple[Optional[_Signed], Optional[str]]:
    if not _is_i_json_strict(envelope) or not _is_i_json_strict(signature):
        return None, "envelope or signature is not valid I-JSON"
    sa = _Signed(envelope, signature, validate_profile(envelope, schema_name))
    sa.evidence_id = _str(envelope.get("evidenceId"))
    sa.correlation_id = _str((_obj(envelope.get("activity")) or {}).get("correlationId"))
    actor = _obj(envelope.get("actor")) or {}
    sa.actor_id = _str(actor.get("id"))
    sa.actor_version = _str(actor.get("version"))
    chain = _obj(envelope.get("chain"))
    if chain is not None:
        seq = _int(chain.get("seq"))
        if seq is not None and seq >= 0:
            sa.seq = seq
        sa.declared_prev = _str(chain.get("prevSignatureSha256"))
    step = _obj(envelope.get("step"))
    if step is not None:
        sa.step_type = _str(step.get("type")) or "?"
        sa.event_time = parse_date_time(step.get("eventTime"))
        sa.consequential = step.get("consequential") is True
        sa.timestamp_declared = _str(step.get("timestamp"))
    sa.binds = _str((_obj(envelope.get("binds")) or {}).get("controlArtifactSignatureSha256"))
    seen: set[str] = set()
    objs = envelope.get("objects")
    for o in objs if isinstance(objs, list) else []:
        if not isinstance(o, dict) or not isinstance(o.get("uri"), str):
            continue
        uri = o["uri"]
        if is_reserved(uri):
            sa.conformance.append("objects[] uses the reserved envelope URI")
            continue
        if uri in seen:
            sa.conformance.append(f"objects[] lists '{uri}' more than once")
            continue
        seen.add(uri)
        sa.objects.append(_SignedObject(uri, _str(o.get("role")) or "?", _str(o.get("contentType")),
                                        _int(o.get("sizeBytes"))))
    return sa, None


# ── One artifact ────────────────────────────────────────────────────────────

@dataclass
class _ArtifactCheck:
    signature_valid: bool = False
    envelope_covered: bool = False
    objects_complete: bool = False
    timestamp_present: bool = False
    timestamp_valid: Optional[bool] = None
    gen_time: Optional[str] = None
    tsa_name: Optional[str] = None
    tsa_trust: Optional[str] = None
    error: Optional[str] = None
    certificate: Optional[SignerCertificateInfo] = None
    objects: list[AgentObjectVerdict] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    confirmed: set = field(default_factory=set)
    """URIs whose supplied digest the signature service confirmed against the signed hashV."""

    def signed_digest(self, uri: str) -> Optional[str]:
        """The digest of a signed object, only when the signature confirmed it."""
        if uri not in self.confirmed:
            return None
        return next((o.hash_hex for o in self.objects if o.signed and o.uri == uri), None)

    @property
    def all_retained(self) -> bool:
        return all(o.retained for o in self.objects if o.signed)

    @property
    def timestamp_ok(self) -> bool:
        return self.timestamp_present and self.timestamp_valid is True


def _check_artifact(sa: _Signed, art: AgentRunArtifact, payloads: Mapping[str, bytes],
                    blind: BlindObjectsVerifier, label: str) -> _ArtifactCheck:
    c = _ArtifactCheck()
    digests: dict[str, str] = {}
    obj_ok = True
    signed_uris = {o.uri for o in sa.objects}
    for so in sa.objects:
        supplied = art.object_digests.get(so.uri)
        if so.uri in payloads:
            hex_ = hash_bytes(payloads[so.uri])
            if supplied is not None and supplied != hex_:
                c.findings.append(f"{label}: supplied payload for '{so.uri}' does not match its supplied digest.")
                obj_ok = False
            digests[so.uri] = hex_
            c.objects.append(AgentObjectVerdict(so.uri, so.role, so.content_type, so.size_bytes, hex_, True, True, True))
        elif supplied is not None:
            digests[so.uri] = supplied
            c.objects.append(AgentObjectVerdict(so.uri, so.role, so.content_type, so.size_bytes, supplied, True, False,
                                                True))
        else:
            c.objects.append(AgentObjectVerdict(so.uri, so.role, so.content_type, so.size_bytes, "", True, False, False))
            c.findings.append(f"{label}: signed object '{so.uri}' ({so.role}) was not supplied (no digest, no payload).")
            obj_ok = False
    for uri, hex_ in art.object_digests.items():
        if uri in signed_uris:
            continue
        c.objects.append(AgentObjectVerdict(uri, "?", None, None, hex_, False, uri in payloads, False))
        c.findings.append(f"{label}: supplied object '{uri}' is not covered by the signature (unsigned data in the record).")
        obj_ok = False
    try:
        envelope_key = digest_key_for(sa.jws, lenient=True)
        digests[envelope_key] = hash_bytes(canonicalize(sa.env))
        r = blind(sa.jws, digests)
        if r is None:
            raise SigillError("blind verifier returned no result")
        c.signature_valid = r.signature_valid
        if r.pqc not in ("absent", "verified"):
            c.signature_valid = False
            c.findings.append(f"{label}: the hybrid seal's ML-DSA commitment is '{r.pqc}'.")
        c.error = r.error
        c.objects_complete = r.complete and not r.unreferenced and not r.missing and obj_ok
        for m in r.missing:
            c.findings.append(f"{label}: the signature covers '{m}' but the envelope does not list it.")
        for u in r.unreferenced:
            c.findings.append(f"{label}: the envelope lists '{u}' but the signature does not cover it.")
        matches: dict[str, bool] = {}
        for uri, hm in r.objects:
            matches.setdefault(uri, hm)
        for i, o in enumerate(c.objects):
            if o.signed and matches.get(o.uri) is True:
                c.confirmed.add(o.uri)
            if o.signed and matches.get(o.uri) is False:
                c.objects[i] = replace(o, hash_match=False)
                c.findings.append(f"{label}: object '{o.uri}' ({o.role}) no longer matches its signed digest.")
        c.envelope_covered = matches.get(envelope_key) is True
        if matches.get(envelope_key) is not True:
            c.objects_complete = False
            c.findings.append(f"{label}: the signature does not cover this envelope.")
        layout = _layout_problem(sa.env, sa.jws)
        if layout is not None:
            c.objects_complete = False
            c.findings.append(f"{label}: the signature and envelope disagree on the object list: {layout}.")
        if r.timestamp is not None:
            c.timestamp_present = True
            c.timestamp_valid = r.timestamp.signature_valid
            c.gen_time = r.timestamp.gen_time
            c.tsa_name = r.timestamp.tsa_name
            c.tsa_trust = r.timestamp.trust
        c.certificate = r.certificate
        if not c.signature_valid:
            c.findings.append(f"{label}: signature invalid{' — ' + r.error if r.error else ''}.")
    except Exception as ex:  # noqa: BLE001 — a verifier failure is a finding, never a crash
        c.error = str(ex)
        c.findings.append(f"{label}: verification failed — {ex}")
    return c


def _time(s: Optional[str]) -> Optional[datetime]:
    return parse_date_time(s) if isinstance(s, str) else None


# ── Control Evaluation v2 ───────────────────────────────────────────────────

_SEALED_FOR_MEDIA_TYPE = "application/vnd.sigill.sealed-for"
_RESULT_RANK = {"PASS": 0, "INDETERMINATE": 1, "FAIL": 2}


def _normalize_id(id_: str) -> str:
    return (id_[9:] if id_.lower().startswith("urn:uuid:") else id_).lower()


def _sealed_for_of(jws: dict) -> Optional[str]:
    """The "sealed for" role of the classical signature's protected header (CE v2 §8), or None."""
    entries = jws.get("signatures") if isinstance(jws.get("signatures"), list) else [jws]
    for e in entries:
        if not isinstance(e, dict) or not isinstance(e.get("protected"), str):
            continue
        try:
            header = json.loads(_b64u_decode(e["protected"]).decode("utf-8"))
        except ValueError:  # bad base64url, UTF-8 or JSON
            continue
        header = _obj(header)
        alg = _str(header.get("alg")) if header else None
        if alg is not None and alg.upper().startswith("ML-DSA"):
            continue
        claimed = (_obj((header or {}).get("srAts")) or {}).get("claimed")
        for claim in claimed if isinstance(claimed, list) else []:
            if isinstance(claim, dict) and claim.get("mediaType") == _SEALED_FOR_MEDIA_TYPE \
                    and isinstance(claim.get("qVals"), list) and len(claim["qVals"]) == 1:
                return _str(claim["qVals"][0])
        return None
    return None


def _policy_subject_bound(env: dict, subject: dict, events: list[_Signed], ctl_sig: Optional[str],
                          run_end_sig: Optional[str]) -> bool:
    """CE v2 §4.2: a policy evaluation names the Control Artifact, the event at throughSeq and, when finalized,
    run_end."""
    if ctl_sig is None or _str(subject.get("controlArtifactSignatureSha256")) != ctl_sig:
        return False
    policy = _obj(env.get("policy")) or {}
    through = _int((_obj(policy.get("prefix")) or {}).get("throughSeq"))
    at = next((e for e in events if e.seq is not None and e.seq == through), None)
    if at is None or _str(subject.get("throughSignatureSha256")) != signature_sha256(at.jws):
        return False
    return _str(policy.get("state")) != "finalized" \
        or (run_end_sig is not None and _str(subject.get("runEndSignatureSha256")) == run_end_sig)


@dataclass
class _EvaluationV2Check:
    findings: list[str] = field(default_factory=list)
    facts_match: Optional[bool] = None
    digests_match: Optional[bool] = None
    qualified_required: bool = False
    qualified_met: Optional[bool] = None
    policy_status: Optional[str] = None
    state: Optional[str] = None
    results_recomputed: bool = False
    enforcement_recomputed: bool = False
    notes: list[str] = field(default_factory=list)


def _ids_of(arr: Any) -> list[str]:
    out = []
    for x in arr if isinstance(arr, list) else []:
        v = _str(x.get("id")) if isinstance(x, dict) else _str(x)
        if v is not None:
            out.append(v)
    return out


def _check_evaluation_v2(sa: _Signed, c: _ArtifactCheck, payloads: Mapping[str, bytes], ctl: Optional[_Signed],
                         events: list[_Signed], label: str, engine: Optional[PolicyEngine] = None,
                         budget: Optional[list[int]] = None, signed: Optional[Mapping[Any, dict]] = None) \
        -> _EvaluationV2Check:
    """The kind-specific rules of ``spec/control-evaluation-v2.md`` §2–§5. Schema conformance is checked elsewhere."""
    r = _EvaluationV2Check()

    def bad(m: str) -> None:
        r.findings.append(f"{label}: {m}.")
    env = sa.env
    kind = _str(env.get("kind"))
    controls = [x for x in (env.get("controls") if isinstance(env.get("controls"), list) else [])
                if isinstance(x, dict)]

    # §2: overall follows from the controls.
    worst = "PASS"
    for x in controls:
        res = _str(x.get("result")) or ""
        if res in _RESULT_RANK and _RESULT_RANK[res] > _RESULT_RANK[worst]:
            worst = res
    if _str(env.get("overall")) != worst:
        bad(f"overall is {_n(_str(env.get('overall')))}, but its controls give {worst}")
    ids = [_str(x.get("id")) or "" for x in controls]
    for dup in dict.fromkeys(i for i in ids if ids.count(i) > 1):
        bad(f"control '{dup}' is reported more than once")
    for x in controls:
        has_where = x.get("where") is not None
        is_pass = _str(x.get("result")) == "PASS"
        if kind != "policy" and has_where:
            bad(f"control '{_n(_str(x.get('id')))}' carries where, which only a policy evaluation may")
        if kind == "policy" and has_where == is_pass:
            bad(f"control '{_n(_str(x.get('id')))}': where must be present exactly when the result is not PASS")

    def signed_bytes(role: str) -> Optional[bytes]:
        """The bytes of a signed object: only when supplied and equal to what the signature confirmed."""
        o = next((x for x in sa.objects if x.role == role), None)
        if o is None or o.uri not in payloads:
            return None
        b = payloads[o.uri]
        if c.signed_digest(o.uri) != hash_bytes(b):
            bad(f"the supplied {role} bytes are not the signed ones")
            return None
        return b

    def same_ids(expected: list[str], what: str) -> None:
        want, got = set(expected), set(ids)
        for m in sorted(want - got, key=utf16_key):
            bad(f"{what} '{m}' is not reported")
        for m in sorted(got - want, key=utf16_key):
            bad(f"control '{m}' is not one of the control set's {what}s")

    cs_bytes = signed_bytes("control-set")
    cs = _parse_control_set(cs_bytes) if cs_bytes is not None else None  # the one strict control-set parse
    if kind == "state":
        if cs is not None:  # digests-only bundles keep v1 behaviour
            same_ids(_ids_of(cs.get("controls")), "state control")
    elif kind == "attested":
        if cs is None:
            bad("the control-set object is not supplied, so it cannot be checked that every private control was "
                "reported")
        else:
            same_ids(_ids_of(cs.get("privateControls")), "private control")
    elif kind == "policy":
        facts_bytes = signed_bytes("evaluation-facts")
        approval_bytes = signed_bytes("policy-approval")
        _check_policy(env, cs_bytes, cs, facts_bytes, approval_bytes, sa, ctl, events, r, bad, same_ids, engine,
                      lambda m: r.notes.append(f"{label}: {m}."), budget, signed or {})
    return r


def _json_doc(b: Optional[bytes]) -> Optional[dict]:
    if b is None:
        return None
    try:
        return _obj(json.loads(b))
    except (ValueError, RecursionError):  # deep nesting is malformed input, never an escaping exception
        return None


def _check_policy(env: dict, cs_bytes: Optional[bytes], cs: Optional[dict], facts_bytes: Optional[bytes],
                  approval_bytes: Optional[bytes], sa: _Signed, ctl: Optional[_Signed], events: list[_Signed],
                  r: _EvaluationV2Check, bad: Callable[[str], None],
                  same_ids: Callable[[list[str], str], None], engine: Optional[PolicyEngine] = None,
                  note: Callable[[str], None] = lambda m: None, budget: Optional[list[int]] = None,
                  signed: Mapping[Any, dict] = MappingProxyType({})) -> None:
    """``signed``: the object digests each signature confirms, by event seq and ``"control"`` for the Control
    Artifact — what facts v2 and the enforcement comparison read."""
    policy = _obj(env.get("policy")) or {}
    r.policy_status = _str(policy.get("policyStatus"))
    r.state = _str(policy.get("state"))
    if cs_bytes is None or cs is None:
        bad("the control-set object is not supplied, so the evaluation cannot be checked")
        return
    cs_object = next((o for o in sa.objects if o.role == "control-set"), None)
    if (cs_object.content_type if cs_object else None) != POLICY_CONTROL_SET_CONTENT_TYPE:
        bad("its control set is not a policy control set")
    cedar = cs.get("cedar")
    v3 = _str(env.get("schemaVersion")) == "3"
    if AgentPolicy.validate(cs_bytes) or (not isinstance(cedar, dict) and "schemaVersion" not in cs):
        bad("its control set is not a valid policy control set with Cedar rules")
        return
    if ("schemaVersion" in cs) != v3:
        bad("a policy evaluation of a v2 control set is a ControlEvaluation v3, of a v1 control set a ControlEvaluation "
            "v2")
        return
    cedar = cedar if isinstance(cedar, dict) else {}  # v3 §2: a v2 control set may have no cedar member

    digests = AgentPolicy.compute_digests(cs_bytes)
    r.digests_match = (digests.approval_scope_digest == _str(policy.get("approvalScopeDigest"))
                       and digests.cedar_digest == _str(policy.get("cedarDigest")))
    if r.digests_match is False:
        bad("approvalScopeDigest or cedarDigest does not recompute from its control set")
    if _str((_obj(policy.get("evaluator")) or {}).get("schemaSha256")) != _str(cedar.get("schemaSha256")):
        bad("evaluator.schemaSha256 is not the control set's cedar.schemaSha256")
    same_ids(list(_obj((_obj(cedar.get("policies")) or {}).get("staticPolicies")) or {}), "rule")
    declares_private = isinstance(cs.get("privateControls"), list) and len(cs["privateControls"]) > 0
    if declares_private != (policy.get("privateControlsReported") is not None):
        bad("privateControlsReported must be present exactly when the control set declares private controls")

    # Prefix (§4.2).
    prefix = _obj(policy.get("prefix")) or {}
    through = _int(prefix.get("throughSeq"))
    through = -2 if through is None else through
    raw_missing = prefix.get("missingSeqs")
    missing = [_int(m) for m in (raw_missing if isinstance(raw_missing, list) else [])]
    missing_ok = all(m is not None for m in missing) and all(a < b for a, b in zip(missing, missing[1:])) \
        and (not missing or missing[0] == through + 1)
    if not missing_ok:
        bad("prefix.missingSeqs must be ascending, start right after throughSeq and repeat nothing")
    prefix_events = [e for e in events if e.seq is not None and e.seq <= through]
    contiguous = through >= -1 and len(prefix_events) == through + 1 \
        and len({e.seq for e in prefix_events}) == through + 1
    run_end = next((e for e in prefix_events if e.step_type == "run_end"), None)
    final_seq = _int(prefix.get("finalSeq"))
    if final_seq != (_int((_obj(run_end.env.get("step")) or {}).get("finalSeq")) if run_end else None):
        bad("prefix.finalSeq is not the evaluated run_end's finalSeq")
    finalized = run_end is not None and not missing
    if (r.state == "finalized") != finalized:
        bad(f"state is {_n(r.state)}, but the evaluated prefix is {'finalized' if finalized else 'partial'}")

    # Facts (§4.5): rebuilt from the signed events, byte for byte.
    agent_id = _str((_obj(ctl.env.get("agent")) or {}).get("id")) if ctl is not None else None
    if facts_bytes is None:
        bad("the evaluation-facts object is not supplied, so the facts cannot be rebuilt")
    elif not contiguous:
        bad(f"the bundle lacks events of the evaluated prefix seq 0…{through}")
    elif agent_id is None or sa.correlation_id is None:
        bad("the agent id or correlationId the facts depend on is missing")
    elif missing_ok:
        rebuilt = _build_facts(agent_id, sa.correlation_id, [e.env for e in prefix_events], missing,
                               ({e.seq: signed.get(e.seq, {}) for e in prefix_events}, cedar.get("entities") or [])
                               if v3 else None)
        r.facts_match = rebuilt.data == facts_bytes
        if r.facts_match is False:
            bad("its facts are not the facts of this run's signed events")
        else:
            requests = json.loads(facts_bytes).get("requests")
            seqs = set()
            for q in requests if isinstance(requests, list) else []:
                v = q.get("seq") if isinstance(q, dict) else None
                v = v if isinstance(v, str) else None if _int(v) is None else str(_int(v))
                if v is not None:
                    seqs.add(v)
            wheres = [w for x in env.get("controls") or [] if isinstance(x, dict)
                      for w in (x.get("where") if isinstance(x.get("where"), list) else []) if isinstance(w, str)]
            for w in dict.fromkeys(wheres):
                if w not in seqs:
                    bad(f"where names request '{w}', which is not in its facts")
            if engine is not None:
                rule_ids = list(_obj((_obj(cedar.get("policies")) or {}).get("staticPolicies")) or {})
                cost = len(cs_bytes) * (len(requests) if isinstance(requests, list) else 0)
                _recompute(env, cs_bytes, facts_bytes, rule_ids, cost, engine, budget, r, bad, note)
    if v3 and ctl is not None and contiguous and not sa.conformance:  # a non-conforming member: schema findings only
        _check_enforcement(policy, cs_bytes, ctl, prefix_events, signed, engine, budget, r, bad, note)

    # Approval (§4.4) and required qualified time (§4.7).
    timestamps = _obj(policy.get("timestamps"))
    if r.policy_status == "unapproved":
        if timestamps is not None:
            bad("timestamps is present, but no approval requires qualified time")
        return
    approval = _json_doc(approval_bytes)
    if approval is None:
        bad(f"policyStatus is {_n(r.policy_status)}, but the approval record is not supplied")
        return
    requires_qualified = _str(approval.get("timestamps")) == "qualified"
    if requires_qualified != (timestamps is not None):
        bad("timestamps must be present exactly when the approval record requires qualified time")
    if timestamps is not None:
        r.qualified_required = True
        raw_where = timestamps.get("where")
        where = [w for w in (raw_where if isinstance(raw_where, list) else []) if isinstance(w, str)]
        met = timestamps.get("met") is True
        if met != (not where):
            bad("timestamps.met does not follow from timestamps.where")
        # Order: approval, control, events by seq, run_end — each at most once, events inside the evaluated prefix.
        fixed = {"approval": -3, "control": -2, "run_end": float("inf")}
        ranks = [fixed[w] if w in fixed else int(w) if re.fullmatch(r"0|[1-9][0-9]*", w) else None for w in where]
        if None in ranks:
            bad("timestamps.where names an entry that is not approval, control, a seq or run_end")
        else:
            if not all(a < b for a, b in zip(ranks, ranks[1:])):
                bad("timestamps.where is not in order or repeats an entry")
            if any(w not in fixed and rk > through for w, rk in zip(where, ranks)):
                bad("timestamps.where names an event outside the evaluated prefix")
        if "run_end" in where and r.state != "finalized":
            bad("timestamps.where names run_end, but the evaluated prefix has none")
        r.qualified_met = met and not where
    if _str(approval.get("schemaName")) != "AgentPolicyApproval" or _str(approval.get("decision")) != "approved":
        bad("its policy-approval object is not an approval record")
    if _str(approval.get("approvalScopeDigest")) != _str(policy.get("approvalScopeDigest")):
        bad("the approval record approves another approval scope")
    if _str(approval.get("agentId")) != agent_id:
        bad("the approval record is for another agent")


def _check_enforcement(policy: dict, cs_bytes: bytes, ctl: _Signed, prefix_events: list[_Signed],
                       signed: Mapping[Any, dict], engine: Optional[PolicyEngine], budget: Optional[list[int]],
                       r: _EvaluationV2Check, bad: Callable[[str], None], note: Callable[[str], None]) -> None:
    """ControlEvaluation v3 §7: ``policy.enforcement`` against the run — its core-free rules always, the whole member
    recomputed when the verifier has the core the evaluation names."""
    from sigill_sdk._agent_compare import compare, member_problems
    member = policy.get("enforcement")
    named = _str((_obj(policy.get("evaluator")) or {}).get("engine"))
    events = [(e.env, signed.get(e.seq, {})) for e in prefix_events]
    control = AgentRunArtifact(ctl.env, {}, dict(signed.get("control", {})))
    try:
        problems = member_problems(member, control, events, named)
    except ValueError as e:  # the run cannot be compared at all (e.g. a record without enforcer.engine)
        problems = [f"its enforcement comparison cannot be checked: {str(e).rstrip('.')}"]
    for m in problems:
        bad(m)
    if problems:
        return
    if _obj(member).get("comparison") != "performed":  # a not_performed member says nothing to reproduce (§7)
        return
    if engine is None:
        note("its enforcement comparison was not recomputed: no engine was given")
        return
    try:
        mine = f"cedar-policy@{engine.version}"
        if named != mine:
            note(f"its enforcement comparison was not recomputed: it names the engine {_n(named)}, the verifier has "
                 f"{mine}")
            return
        cost = len(cs_bytes) * len(prefix_events)
        if budget is not None:
            if cost > budget[0]:
                note("its enforcement comparison was not recomputed: the recomputation budget of this verification is "
                     "used up")
                return
            budget[0] -= cost
        again = compare(control, [AgentRunArtifact(env, {}, dict(d)) for env, d in events], cs_bytes, engine)
        if not _json_equal(again, member):
            bad(f"its enforcement comparison does not recompute with {mine}")
            return
    except Exception as e:  # noqa: BLE001 — the verifier never raises because of an engine
        message = str(e).rstrip(".")
        if isinstance(e, PolicyEngineError) and e.refused:
            bad(f"its enforcement comparison cannot be recomputed: {message}")
        else:
            note(f"its enforcement comparison was not recomputed: {message}")
        return
    r.enforcement_recomputed = True


RECOMPUTE_BUDGET = 536_870_912
"""What one run verification may spend on recomputing policy evaluations, in control-set bytes × facts requests
(an evaluation's cost grows with both): a crafted bundle cannot keep a verifier busy for hours."""


def _recompute(env: dict, cs_bytes: bytes, facts_bytes: bytes, rule_ids: list[str], cost: int, engine: PolicyEngine,
               budget: Optional[list[int]], r: _EvaluationV2Check, bad: Callable[[str], None],
               note: Callable[[str], None]) -> None:
    """§4.6: the results again with the engine, compared with the evaluation's controls and overall. ``budget``: what
    is left of this verification's :data:`RECOMPUTE_BUDGET` (one mutable item)."""
    controls = [x for x in env.get("controls") or [] if isinstance(x, dict)]
    claimed_ids = [_str(x.get("id")) for x in controls]
    # Exactly the rule ids, none repeated: otherwise the evaluation is already invalid and a repeated id could hide
    # a false result behind a true one.
    if len(set(claimed_ids)) != len(claimed_ids) or set(claimed_ids) != set(rule_ids):
        return
    try:
        mine = f"cedar-policy@{engine.version}"
        named = _str((_obj((_obj(env.get("policy")) or {}).get("evaluator")) or {}).get("engine"))
        if named != mine:
            note(f"its results were not recomputed: it names the engine {_n(named)}, the verifier has {mine}")
            return
        if budget is not None:
            if cost > budget[0]:
                note("its results were not recomputed: the recomputation budget of this verification is used up")
                return
            budget[0] -= cost
        ev = AgentPolicy.evaluate(cs_bytes, facts_bytes, engine)
    except Exception as e:  # noqa: BLE001 — the verifier never raises because of an engine
        message = str(e).rstrip(".")  # the finding or note adds the full stop
        if isinstance(e, PolicyEngineError) and e.refused:
            bad(f"its results cannot be recomputed: {message}")
        else:
            note(f"its results were not recomputed: {message}")
        return
    claimed = {x.get("id"): x for x in controls}
    for c in ev.rules:
        x = claimed[c.id]
        where = x.get("where") if isinstance(x.get("where"), list) else []
        if _str(x.get("result")) != c.result or list(where) != list(c.where or []):
            got = c.result + (f" at {', '.join(c.where)}" if c.where else "")
            bad(f"its results do not recompute: rule '{c.id}' is {got} with {mine}, not "
                f"{_n(_str(x.get('result')))}{' at ' + ', '.join(map(str, where)) if where else ''}")
            return
    if _str(env.get("overall")) != ev.overall:
        bad(f"its results do not recompute: overall is {ev.overall} with {mine}, not {_n(_str(env.get('overall')))}")
        return
    r.results_recomputed = True


# ── Agent Enforcement v1 §5 ─────────────────────────────────────────────────

def _enforcement_findings(envs: list[dict], control_set: Optional[tuple[Optional[str], bytes]]) -> \
        list[EnforcementFinding]:
    """The §5 findings over the run's events (seq order), in the order of its table. ``control_set``: the run's
    control-set object (content type, signed bytes), when the verifier was given its bytes."""
    def step(e: dict) -> dict:
        return _obj(e.get("step")) or {}

    def tool(e: dict) -> Optional[dict]:
        return _obj(step(e).get("tool"))

    def use_id(e: dict) -> Optional[str]:
        return _str((tool(e) or {}).get("useId"))

    def name(e: dict) -> Optional[str]:
        return _str((tool(e) or {}).get("name"))

    def seq(e: dict) -> int:
        return _int((_obj(e.get("chain")) or {}).get("seq"))

    def is_record(e: Optional[dict]) -> bool:
        return e is not None and step(e).get("type") == "authorization" and "enforcer" in step(e)

    def halted_end(e: Optional[dict]) -> bool:
        return e is not None and step(e).get("type") == "run_end" and step(e).get("runDisposition") == "halted"

    def same(a: Optional[str], b: Optional[str]) -> bool:
        """An absent (or non-string) value equals nothing, not even another absent one."""
        return a is not None and a == b

    by_seq: dict = {}
    for e in envs:  # two events at one seq: the first in bundle order is the event at that seq
        by_seq.setdefault(seq(e), e)
    envs = list(by_seq.values())
    of_type = {t: [e for e in envs if step(e).get("type") == t] for t in ("tool_call", "tool_result", "run_end")}
    records = [e for e in envs if is_record(e)]
    out: list[EnforcementFinding] = []
    for r in of_type["tool_result"]:
        if not any(seq(c) < seq(r) and same(use_id(c), use_id(r)) and same(name(c), name(r))
                   for c in of_type["tool_call"]):
            out.append(EnforcementFinding("orphan_result", [seq(r)]))
    first: dict = {}
    for r in of_type["tool_result"]:
        if use_id(r) is None:
            continue
        if use_id(r) in first:
            out.append(EnforcementFinding("conflicting_result", [first[use_id(r)], seq(r)]))
        else:
            first[use_id(r)] = seq(r)
    for r in of_type["tool_result"]:
        d = next((x for x in records if tool(x) is not None and same(use_id(x), use_id(r))), None)
        if d is not None:
            out.append(EnforcementFinding("executed_after_denial", sorted([seq(d), seq(r)])))
    calls: dict = {}
    for c in of_type["tool_call"]:
        if use_id(c) is not None:
            calls.setdefault(use_id(c), []).append(seq(c))
    out.extend(EnforcementFinding("duplicate_use_id", s) for s in calls.values() if len(s) > 1)
    for r in records:
        prev = by_seq.get(seq(r) - 1)
        if tool(r) is not None:
            placed = prev is not None and step(prev).get("type") == "tool_call" \
                and same(_str((tool(prev) or {}).get("name")), _str(tool(r).get("name"))) \
                and same(use_id(prev), use_id(r))
        else:
            placed = prev is None or step(prev).get("type") != "tool_call"
        if is_record(prev) or not placed:
            out.append(EnforcementFinding("misplaced_decision", [seq(r)]))
    for e in of_type["run_end"]:
        if halted_end(e) and not is_record(by_seq.get(seq(e) - 1)):
            out.append(EnforcementFinding("unrecorded_halt", [seq(e)]))
    # Every record without tool is a halt, and so is every unavailable record.
    for r in records:
        if (_str((_obj(step(r).get("enforcer")) or {}).get("reason")) == "unavailable" or tool(r) is None) \
                and not halted_end(by_seq.get(seq(r) + 1)):
            out.append(EnforcementFinding("continued_after_halt", [seq(r)]))
    # Fails closed: only bytes that parse strictly as an object without schemaVersion (a v1 control set) are spared.
    if control_set is not None and control_set[0] == POLICY_CONTROL_SET_CONTENT_TYPE:
        doc = _parse_control_set(control_set[1])
        not_v4 = [seq(e) for e in envs if e.get("schemaVersion") != "4"]
        if not_v4 and (doc is None or "schemaVersion" in doc):
            out.append(EnforcementFinding("evidence_version_mismatch", not_v4))
    return out


_ENFORCEMENT_TEXT = {
    "orphan_result": "a tool_result with no earlier tool_call of the same useId and tool name",
    "conflicting_result": "a second tool_result for the same useId",
    "executed_after_denial": "a tool_result for a call an enforcement record denied",
    "duplicate_use_id": "tool_calls share a useId",
    "misplaced_decision": "an enforcement record that does not directly follow the event it decides",
    "unrecorded_halt": "a halted run_end that does not directly follow an enforcement record",
    "continued_after_halt": "the run continued after an enforcement record that halts it",
    "evidence_version_mismatch": "the policy control set does not parse strictly as a v1 document, but the events "
                                 "are not all schemaVersion 4",
}


# ── The run ─────────────────────────────────────────────────────────────────

def verify_agent_run(bundle: AgentRunBundle, verifier: BlindObjectsVerifier, *,
                     expected_signers: Optional[Sequence[str]] = None,
                     expected_evaluation_signers: Optional[Sequence[str]] = None,
                     engine: Optional[PolicyEngine] = None) -> AgentRunVerificationResult:
    """Verifies a run bundle (common rules §8). Never raises for malformed
    evidence: that is an invalid verdict.

    :param expected_signers: ``x5t#S256`` thumbprints of the certificates the
        producer seals with (§3); when given, a run signed by anyone else fails.
    :param expected_evaluation_signers: the same for Control Evaluations.
    :param engine: a Cedar engine (e.g. :class:`CedarEngine`) to recompute the results of policy evaluations of a v1
        control set whose facts and control set are supplied (Control Evaluation v2 §4.6); results that differ make
        the evaluation invalid. Without one, the results are the evaluator's, as before.
    """
    if bundle is None:
        raise ValueError("bundle is required")
    if verifier is None:
        raise ValueError("verifier is required")

    findings: list[str] = []
    warnings: list[str] = []
    checks: dict[str, str] = {}

    ctl: Optional[_Signed] = None
    ctl_error: Optional[str] = None
    if bundle.control_artifact is not None:
        ctl, ctl_error = _parse_signed(bundle.control_artifact.envelope, bundle.control_artifact.signature,
                                       CONTROL_ARTIFACT_SCHEMA)

    parsed = []
    for i, a in enumerate(bundle.artifacts):
        sa, error = _parse_signed(a.envelope, a.signature, _execution_schema_for(a.envelope))
        parsed.append((a, i, sa, error))
    big = 2 ** 31 - 1
    arts = sorted(parsed, key=lambda p: (p[2].seq if p[2] is not None and p[2].seq is not None else big, p[1]))
    good = [p[2] for p in arts if p[2] is not None]
    starts = [s for s in good if s.step_type == "run_start"]
    # The reference event: run_start, else the first event. Binding, signer and actor are judged against it.
    reference = starts[0] if len(starts) == 1 else (good[0] if good else None)

    def label_of(s: _Signed) -> str:
        return f"seq {s.seq}" if s.seq is not None else "an event without seq"
    reference_label = "" if reference is None else "run_start" if reference.step_type == "run_start" \
        else label_of(reference)

    # ── correlation: the run identifier comes only from the signed envelopes, never from the bundle.
    correlation = reference.correlation_id if reference is not None and reference.correlation_id else \
        next((s.correlation_id for s in good if s.correlation_id), None)
    corr_ok = True
    for s in good:
        if not s.correlation_id:
            corr_ok = False
            findings.append(f"{label_of(s)}: no signed correlationId (activity.correlationId).")
    if any(s.correlation_id and s.correlation_id != correlation for s in good):
        corr_ok = False
        findings.append("An event's signed correlationId does not belong to this run (cross-run splice).")
    checks["correlation"] = "ok" if corr_ok else "bad"

    # ── sequence
    missing: list[int] = []
    seq_ok = True
    expected = 0
    for _, _, sa, _ in arts:
        if sa is None:
            seq_ok = False
            continue
        if sa.seq is None:
            seq_ok = False
            findings.append(f"{sa.step_type}: no valid chain.seq in the signed envelope.")
            continue
        sq = sa.seq
        if sq < expected:
            seq_ok = False
            findings.append(f"Duplicate signed seq {sq}.")
            continue
        while expected < sq and len(missing) < _MAX_MISSING_LISTED:
            missing.append(expected)
            expected += 1
        if expected < sq:
            seq_ok = False
            findings.append(f"Sequence gap too large to list (signed seq jumps to {sq}).")
        expected = sq + 1
    if missing:
        seq_ok = False
        findings.append(f"Sequence gap: no artifact for seq {', '.join(str(m) for m in missing)} (deleted or withheld).")
    if arts:
        if not starts:
            seq_ok = False
            findings.append("The run has no run_start.")
        elif len(starts) > 1:
            seq_ok = False
            findings.append(f"More than one run_start (seq {', '.join(_n(s.seq) for s in starts)}).")
        elif starts[0].seq != 0:
            seq_ok = False
            findings.append("run_start is not at seq 0.")
    checks["sequence"] = "ok" if seq_ok else "bad"

    # ── the signed timestamp policy, from the Control Artifact (§4)
    policy: Optional[AgentTimestampPolicy] = None
    policy_ok = True
    policy_signed = False
    if ctl is not None:
        if "timestampPolicy" not in ctl.env:
            policy = AgentTimestampPolicy()
            warnings.append("The Control Artifact signs no timestampPolicy: the run is judged under the default policy.")
        else:
            signed = AgentTimestampPolicy._from_json(ctl.env["timestampPolicy"])
            if signed is not None:
                policy = signed
                policy_signed = True
            else:
                policy_ok = False
                policy = AgentTimestampPolicy()
                findings.append("control artifact: the signed timestampPolicy is malformed.")

    # ── one signer per run (§3): the reference event's, else the first that has one, else the Control Artifact's
    run_signer = next((t for t in (signer_of(s.jws)[0] for s in ([reference] if reference else []) + good)
                       if t is not None), None)
    if run_signer is None and ctl is not None:
        run_signer = signer_of(ctl.jws)[0]
    chain_ok = env_ok = sig_ok = ts_ok = obj_ok = True
    obj_warn = False
    later_binds_ok = True
    # §3.1: one organisation per run. Every mark must be the run's; a seal without one is only reported, unless a mark is pinned.
    marks = [organisation_mark_of(s.jws) for s in good + ([ctl] if ctl is not None else [])]
    run_mark = (organisation_mark_of(reference.jws) if reference else None) or next((m for m in marks if m is not None), None)
    mark_pinned = (run_signer is not None and expected_signers is not None and run_signer not in expected_signers
                   and is_expected_signer(expected_signers, run_signer, run_mark))

    def mark_problem(jws: dict) -> Optional[str]:
        mark = organisation_mark_of(jws)
        if mark is None:
            return "carries no organisation mark, and a mark is expected" if mark_pinned else None
        return None if mark == run_mark else "sealed for a different organisation than the run (organisation mark)"

    if run_signer is not None and expected_signers is not None \
            and not is_expected_signer(expected_signers, run_signer, run_mark):
        sig_ok = False
        findings.append(f"The run's signer (x5t#S256 {run_signer}) is not among the expected signers.")

    ts_required = ts_present = ts_valid = 0
    anchor_valid = False
    certificates: list[SignerCertificateInfo] = []
    shared_certificate = False

    def add_certificate(cert: Optional[SignerCertificateInfo]) -> None:
        nonlocal shared_certificate
        shared_certificate = shared_certificate or (cert is not None and cert.shared)
        if cert is not None and not any(x.subject == cert.subject and x.issuer == cert.issuer for x in certificates):
            certificates.append(cert)
    verdicts: list[AgentStepVerdict] = []
    prev_sig_hash: Optional[str] = None
    prev_seq = -1
    coverage = _TimestampCoverage(policy)
    timeline: list[tuple[int, Optional[datetime], Optional[datetime]]] = []
    sealed_objects: list[tuple[str, _ArtifactCheck]] = []
    signed: dict = {}  # the object digests each signature confirms: event seq → {uri: hex}, and "control"
    stamped: list[tuple[str, _ArtifactCheck]] = []  # events, in seq order

    for art, index, sa, error in arts:
        if sa is None:
            env_ok = sig_ok = obj_ok = chain_ok = False
            findings.append(f"artifacts[{index}]: {error}")
            verdicts.append(AgentStepVerdict(seq=-1, step_type="?", error=error))
            prev_sig_hash = None
            continue
        seq = sa.seq if sa.seq is not None else -1
        label = label_of(sa)
        if sa.conformance:
            env_ok = False
            findings.extend(f"{label}: {e}." for e in sa.conformance)
        if reference is not None and (sa.actor_id != reference.actor_id or sa.actor_version != reference.actor_version):
            env_ok = False
            findings.append(f"{label}: signed actor/version ({_n(sa.actor_id)}, {_n(sa.actor_version)}) differs from "
                            f"{reference_label} ({_n(reference.actor_id)}, {_n(reference.actor_version)}).")
        signer, signer_problem = signer_of(sa.jws)
        if signer_problem is not None:
            sig_ok = False
            findings.append(f"{label}: {signer_problem}.")
        elif signer != run_signer:
            sig_ok = False
            findings.append(f"{label}: signed by a different certificate than the run (x5t#S256 {signer}).")
        other = mark_problem(sa.jws)
        if other is not None:
            sig_ok = False
            findings.append(f"{label}: {other}.")
        cty_problem = _content_type_problem(sa.jws, EXECUTION_EVIDENCE_CONTENT_TYPE)
        if cty_problem is not None:
            sig_ok = False
            findings.append(f"{label}: {cty_problem}.")
        if sa is not reference and sa.binds is not None and sa.binds != (reference.binds if reference else None):
            later_binds_ok = False
            findings.append(f"{label} binds another control artifact than {reference_label}.")

        if seq == 0:
            link_ok = sa.declared_prev is None
            if not link_ok:
                findings.append("seq 0 must not carry prevSignatureSha256.")
        elif seq < 0 or prev_seq != seq - 1 or prev_sig_hash is None:
            link_ok = False
        else:
            link_ok = sa.declared_prev == prev_sig_hash
            if not link_ok:
                findings.append(f"{label}: prevSignatureSha256 does not match the signature of seq {prev_seq}.")
        if not link_ok:
            chain_ok = False

        required = coverage.next(seq, sa.step_type, sa.consequential, sa.timestamp_declared == "required",
                                 sa.event_time)
        if required:
            ts_required += 1

        c = _check_artifact(sa, art, bundle.payloads, verifier, label)
        signed[seq] = {o.uri: c.signed_digest(o.uri) for o in sa.objects if c.signed_digest(o.uri) is not None}
        findings.extend(c.findings)
        if not c.all_retained:
            obj_warn = True
        sealed_objects.append((label, c))
        stamped.append((label, c))
        if not c.signature_valid:
            sig_ok = False
        if not c.objects_complete:
            obj_ok = False
        if c.timestamp_present:
            ts_present += 1
            if c.timestamp_valid is True:
                ts_valid += 1
        if required and not c.timestamp_ok:
            ts_ok = False
            findings.append(f"{label} ({sa.step_type}): a timestamp is required here by the signed policy and it is "
                            f"{'invalid' if c.timestamp_present else 'missing'}.")
        elif c.timestamp_present and c.timestamp_valid is False:
            ts_ok = False
            findings.append(f"{label}: timestamp invalid.")
        if sa.step_type == "run_end" and c.timestamp_ok and c.signature_valid:
            anchor_valid = True
        timeline.append((seq, sa.event_time, _time(c.gen_time) if c.timestamp_ok else None))
        add_certificate(c.certificate)

        verdicts.append(AgentStepVerdict(
            seq=seq, step_type=sa.step_type, evidence_id=sa.evidence_id, prev_signature_sha256=sa.declared_prev,
            signature_sha256=signature_sha256(sa.jws), actor_id=sa.actor_id, actor_version=sa.actor_version,
            event_time=_format_time(sa.event_time) if sa.event_time else None, consequential=sa.consequential,
            timestamp_declared=sa.timestamp_declared, signature_valid=c.signature_valid, signer=signer,
            timestamp_required=required, timestamp_present=c.timestamp_present, timestamp_valid=c.timestamp_valid,
            timestamp_gen_time=c.gen_time, tsa_name=c.tsa_name, objects_complete=c.objects_complete,
            chain_link_valid=link_ok, error=c.error, certificate=c.certificate, objects=c.objects))
        prev_sig_hash = signature_sha256(sa.jws)
        prev_seq = seq

    # ── delegation §3.1: the execution artifacts of one run are all v1, v2 or v3, never mixed
    versions: list = []
    for g in good:
        v = _str(g.env.get("schemaVersion"))
        if v not in versions:
            versions.append(v)
    if len(versions) > 1:
        env_ok = False
        shown = sorted((_n(v) for v in versions), key=utf16_key)
        findings.append(f"The run's execution artifacts mix schemaVersion {' and '.join(shown)}; one run uses one "
                        f"version.")

    # ── the Control Artifact
    control_ok = later_binds_ok
    ctl_check: Optional[_ArtifactCheck] = None
    ctl_sig = signature_sha256(bundle.control_artifact.signature) if bundle.control_artifact is not None else None
    if bundle.control_artifact is None:
        # run_start must bind a Control Artifact, so a bundle without one is incomplete. Leaving it out must
        # not turn an invalid run into a finalized one (it may hide a stricter policy or a broken basis).
        binding = "run_only" if good else "unbound"
        control_ok = False
        if reference is not None and reference.binds is not None:
            findings.append(f"{reference_label} binds Control Artifact {reference.binds}, which was not supplied.")
        else:
            findings.append("No Control Artifact supplied, and "
                            f"{'no event' if reference is None else reference_label} binds none.")
        control = AgentControlVerdict()
    elif ctl is None:
        control_ok = env_ok = False
        findings.append(f"control artifact: {ctl_error}")
        binding = "unbound"
        control = AgentControlVerdict(present=True)
    else:
        label = "control artifact"
        for e in ctl.conformance:
            env_ok = False
            findings.append(f"{label}: {e}.")
        signer, signer_problem = signer_of(ctl.jws)
        if signer_problem is not None:
            sig_ok = False
            findings.append(f"{label}: {signer_problem}.")
        elif signer != run_signer:
            sig_ok = False
            findings.append(f"{label}: signed by a different certificate than the run (x5t#S256 {signer}).")
        other = mark_problem(ctl.jws)
        if other is not None:
            sig_ok = False
            findings.append(f"{label}: {other}.")
        cty_problem = _content_type_problem(ctl.jws, CONTROL_ARTIFACT_CONTENT_TYPE)
        if cty_problem is not None:
            sig_ok = False
            findings.append(f"{label}: {cty_problem}.")
        ctl_check = _check_artifact(ctl, bundle.control_artifact, bundle.payloads, verifier, label)
        signed["control"] = {o.uri: ctl_check.signed_digest(o.uri) for o in ctl.objects
                             if ctl_check.signed_digest(o.uri) is not None}
        findings.extend(ctl_check.findings)
        if not ctl_check.all_retained:
            obj_warn = True
        sealed_objects.insert(0, (label, ctl_check))
        if not ctl_check.objects_complete:
            obj_ok = control_ok = False
        if not ctl_check.signature_valid:
            sig_ok = control_ok = False
        if not ctl_check.timestamp_ok:
            control_ok = False
            findings.append(f"{label}: a timestamp is required and it is "
                            f"{'invalid' if ctl_check.timestamp_present else 'missing'}.")
        add_certificate(ctl_check.certificate)
        if correlation is not None and ctl.correlation_id != correlation:
            control_ok = False
            findings.append(f"{label}: its signed correlationId is not the run's.")
        agent = _obj(ctl.env.get("agent")) or {}
        agent_id, agent_version = _str(agent.get("id")), _str(agent.get("version"))
        if reference is not None and (agent_id != reference.actor_id or (
                reference.actor_version is not None and agent_version != reference.actor_version)):
            control_ok = False
            findings.append(f"{label}: its agent ({_n(agent_id)}, {_n(agent_version)}) is not the run's actor "
                            f"({_n(reference.actor_id)}, {_n(reference.actor_version)}).")
        bound = False
        if reference is None:
            binding = "control_only"
        elif reference.binds is None or reference.binds != ctl_sig:
            control_ok = False
            binding = "unbound"
            findings.append(f"{reference_label}: binds.controlArtifactSignatureSha256 is not the signatureSha256 of "
                            f"the supplied Control Artifact.")
        else:
            binding = "bound"
            bound = True
        control_set = _obj(ctl.env.get("controlSet")) or {}
        control = AgentControlVerdict(
            present=True, evidence_id=ctl.evidence_id, signature_sha256=ctl_sig,
            signature_valid=ctl_check.signature_valid, objects_complete=ctl_check.objects_complete,
            timestamp_valid=ctl_check.timestamp_ok, timestamp_gen_time=ctl_check.gen_time, signer=signer,
            well_formed=not ctl.conformance, bound=bound, control_set_id=_str(control_set.get("id")),
            control_set_version=_str(control_set.get("version")), agent_id=agent_id, agent_version=agent_version,
            certificate=ctl_check.certificate, objects=ctl_check.objects)
    checks["control"] = "ok" if control_ok else "bad"

    # ── Agent Enforcement v1 §5: a v4 run, or a run whose policy control-set bytes are supplied (signed bytes only)
    control_set: Optional[tuple[Optional[str], bytes]] = None
    cs_objects = [o for o in ctl.objects if o.role == "control-set"] if ctl is not None and ctl_check is not None else []
    if len(cs_objects) == 1 and cs_objects[0].uri in bundle.payloads \
            and ctl_check.signed_digest(cs_objects[0].uri) == hash_bytes(bundle.payloads[cs_objects[0].uri]):
        control_set = (cs_objects[0].content_type, bundle.payloads[cs_objects[0].uri])
    is_v4 = versions == ["4"]
    enforcement_findings = [f for f in _enforcement_findings([g.env for g in good if g.seq is not None], control_set)
                            if is_v4 or f.code == "evidence_version_mismatch"]
    # On a v1–v3 run the check appears only with its one possible finding: the agent-run vectors pin nine checks
    # for v1 runs whose v1 policy control set is supplied.
    if is_v4 or enforcement_findings:
        checks["enforcement"] = "bad" if enforcement_findings else "ok"
        findings.extend(f"enforcement: {_ENFORCEMENT_TEXT[f.code]} ({f.code}; seq {', '.join(str(s) for s in f.seqs)})."
                        for f in enforcement_findings)

    # ── seal time, defence in depth (§8): warnings only
    ctl_at = _time(ctl_check.gen_time) if ctl_check is not None and ctl_check.timestamp_ok else None
    sealed_before_run: Optional[bool] = None
    first = next((t for t in timeline if t[2] is not None), None)
    if ctl_at is not None and first is not None:
        # Differences, not sums: datetime ± timedelta overflows at years 1 and 9999. TSAs state up to 1 s accuracy.
        sealed_before_run = ctl_at - first[2] <= timedelta(seconds=1)
        if not sealed_before_run:
            warnings.append(f"The Control Artifact's timestamp is later than the run's first timestamp (seq {first[0]}): "
                            "the control basis may not have been sealed before the run.")
    # Every eventTime must lie between the Control Artifact's timestamp and the first timestamp at or after
    # its own seq (its own, or the next one: the chain makes it exist before that), within the allowance.
    plausible: Optional[bool] = None
    early: list[int] = []
    late: list[int] = []
    for i, (t_seq, claimed, _) in enumerate(timeline):
        if claimed is None:
            continue
        if ctl_at is not None:
            if plausible is None:
                plausible = True
            if ctl_at - claimed > _SEAL_TIME_ALLOWANCE:
                early.append(t_seq)
        upper = next((t[2] for t in timeline[i:] if t[2] is not None), None)
        if upper is not None:
            if plausible is None:
                plausible = True
            if claimed - upper > _SEAL_TIME_ALLOWANCE:
                late.append(t_seq)
    if early or late:
        plausible = False
    if early:
        warnings.append(f"eventTime earlier than the Control Artifact's timestamp {ctl_check.gen_time} "
                        f"(seq {', '.join(str(x) for x in early)}).")
    if late:
        warnings.append(f"eventTime later than the timestamp that bounds it (seq {', '.join(str(x) for x in late)}).")

    # ── §5: one URI names one content throughout the run (Control Artifact and events)
    first_seen: dict[str, tuple[str, str]] = {}
    for label, check in sealed_objects:
        for o in check.objects:
            if not o.signed or not o.hash_hex:
                continue
            seen = first_seen.get(o.uri)
            if seen is None:
                first_seen[o.uri] = (label, o.hash_hex)
                continue
            if seen[1] == o.hash_hex:
                continue
            obj_ok = False
            findings.append(f"Object '{o.uri}' is signed with different content in {seen[0]} and {label}.")

    # ── every payload must be a signed object of some artifact (§7)
    eval_parsed = [_parse_signed(e.envelope, e.signature, _evaluation_schema_for(e.envelope))
                   for e in bundle.evaluations]
    signed_uris = {o.uri for s in good for o in s.objects}
    signed_uris.update(o.uri for o in (ctl.objects if ctl else []))
    signed_uris.update(o.uri for s, _ in eval_parsed if s is not None for o in s.objects)
    for uri in sorted(bundle.payloads, key=utf16_key):
        if uri in signed_uris:
            continue
        obj_ok = False
        findings.append(f"Supplied payload '{uri}' is not a signed object of any artifact (unsigned data in the "
                        f"record).")
    checks["chain"] = "ok" if chain_ok else "bad"
    checks["envelope"] = "ok" if env_ok else "bad"
    checks["signatures"] = "ok" if sig_ok else "bad"
    checks["objects"] = "bad" if not obj_ok else "warn" if obj_warn else "ok"

    # ── finalization
    ends = [s for s in good if s.step_type == "run_end"]
    end = ends[-1] if ends else None
    disposition: Optional[str] = None
    if end is None:
        checks["finalization"] = "warn"
    else:
        fin_ok = True
        if len(ends) > 1:
            fin_ok = False
            findings.append(f"More than one run_end (seq {', '.join(_n(e.seq) for e in ends)}).")
        end_step = _obj(end.env.get("step")) or {}
        disposition = _str(end_step.get("runDisposition"))
        # Enforcement §3.6: a v4 run may end halted (the guard stopped it).
        if disposition is None or disposition not in _DISPOSITIONS + (
                ("halted",) if _str(end.env.get("schemaVersion")) == "4" else ()):
            fin_ok = False
            findings.append(f"run_end carries no valid runDisposition (got '{disposition or 'none'}').")
        if good[-1] is not end:
            fin_ok = False
            findings.append("run_end is not the last artifact of the chain.")
        final_seq = _int(end_step.get("finalSeq"))
        if final_seq is None or final_seq != end.seq:
            fin_ok = False
            findings.append(f"run_end's finalSeq is {final_seq if final_seq is not None else 'absent'}, not its own "
                            f"seq {_n(end.seq)}.")
        final_prev = _str(end_step.get("finalPrevSignatureSha256"))
        if final_prev is None or final_prev != end.declared_prev:
            fin_ok = False
            findings.append("run_end's finalPrevSignatureSha256 is not its own chain.prevSignatureSha256.")
        if not anchor_valid:
            fin_ok = False
        checks["finalization"] = "ok" if fin_ok else "bad"
    checks["timestamps"] = "bad" if not ts_ok or not policy_ok else "warn" if not anchor_valid or ctl is None else "ok"

    # ── evaluations: reported on their own, never merged into the run verdict
    evaluations: list[AgentEvaluationVerdict] = []
    evaluation_checks: list[tuple[str, _ArtifactCheck]] = []
    eval_notes: list[str] = []
    budget = [RECOMPUTE_BUDGET]  # one per verification, spent in bundle order
    run_end_sig = signature_sha256(end.jws) if end is not None else None

    def with_role(s: _Signed, role: str) -> list[_SignedObject]:
        return [o for o in s.objects if o.role == role]

    for i, (art, (sa, error)) in enumerate(zip(bundle.evaluations, eval_parsed)):
        label = f"evaluation {i}"
        if sa is None:
            evaluations.append(AgentEvaluationVerdict(findings=[f"{label}: {error}"]))
            continue
        ef = [f"{label}: {e}." for e in sa.conformance]
        c = _check_artifact(sa, art, bundle.payloads, verifier, label)
        evaluation_checks.append((label, c))
        ef.extend(c.findings)
        # An evaluation's claim is its envelope: a valid signature over another envelope is no claim at all.
        signature_valid = c.signature_valid and c.envelope_covered
        signer, signer_problem = signer_of(sa.jws)
        if signer_problem is not None:
            signature_valid = False
            ef.append(f"{label}: {signer_problem}.")
        elif expected_evaluation_signers is not None \
                and not is_expected_signer(expected_evaluation_signers, signer, organisation_mark_of(sa.jws)):
            signature_valid = False
            ef.append(f"{label}: its signer (x5t#S256 {signer}) is not among the expected evaluation signers.")
        cty_problem = _content_type_problem(sa.jws, CONTROL_EVALUATION_CONTENT_TYPE)
        if cty_problem is not None:
            signature_valid = False
            ef.append(f"{label}: {cty_problem}.")
        if signer is not None and signer == run_signer:
            warnings.append(f"{label} is signed by the run's own certificate; an independent verifier should seal "
                            f"with its own.")
        if expected_evaluation_signers is None and c.certificate is not None \
                and c.certificate.trust not in _TRUSTED_CHAINS:
            warnings.append(f"{label}: its signing certificate does not chain to a trusted root (trust: "
                            f"{c.certificate.trust}) and no expected evaluation signers were given.")
        if not c.timestamp_ok:
            ef.append(f"{label}: a timestamp is required and it is {'invalid' if c.timestamp_present else 'missing'}.")

        subject = _obj(sa.env.get("subject")) or {}
        is_v2 = _str(sa.env.get("schemaVersion")) in ("2", "3")  # v3 is v2 plus the enforcement comparison
        is_v3_policy = _str(sa.env.get("schemaVersion")) == "3" and _str(sa.env.get("kind")) == "policy"
        kind = _str(sa.env.get("kind")) if is_v2 else None
        if kind == "policy":
            subject_bound = (_policy_subject_bound(sa.env, subject, good, ctl_sig, run_end_sig)
                             and (correlation is None or sa.correlation_id == correlation))
        else:
            subject_bound = (run_end_sig is not None and ctl_sig is not None
                             and subject.get("runEndSignatureSha256") == run_end_sig
                             and subject.get("controlArtifactSignatureSha256") == ctl_sig
                             and (correlation is None or sa.correlation_id == correlation))
        if not subject_bound:
            ef.append(f"{label}: its subject does not name this run's run_end and Control Artifact.")

        control_set_matches = False
        baseline_matches: Optional[bool] = None
        if ctl is not None and bundle.control_artifact is not None:
            e_set, c_set = with_role(sa, "control-set"), with_role(ctl, "control-set")
            # Only digests both signatures confirmed count: the bundle's objectDigests are unsigned.
            eh = c.signed_digest(e_set[0].uri) if len(e_set) == 1 else None
            control_set_matches = (len(e_set) == 1 and len(c_set) == 1 and e_set[0].uri == c_set[0].uri
                                   and eh is not None and eh == ctl_check.signed_digest(c_set[0].uri)
                                   and _json_equal(sa.env.get("controlSet"), ctl.env.get("controlSet")))
            e_base, c_base = with_role(sa, "baseline-state"), with_role(ctl, "baseline-state")
            if e_base:
                bh = c.signed_digest(e_base[0].uri) if len(e_base) == 1 else None
                baseline_matches = (len(e_base) == 1 and len(c_base) == 1 and e_base[0].uri == c_base[0].uri
                                    and bh is not None and bh == ctl_check.signed_digest(c_base[0].uri))
        if not control_set_matches:
            ef.append(f"{label}: its control set is not the one sealed in the Control Artifact.")
        subject_run_end = _str(subject.get("runEndSignatureSha256"))
        if (ctl_sig is not None and _str(subject.get("controlArtifactSignatureSha256")) == ctl_sig
                and subject_run_end is not None and subject_run_end != run_end_sig):
            warnings.append(f"{label} names run_end {subject_run_end} of this control basis, which is not in the "
                            f"bundle: events may have been withheld.")
        if baseline_matches is False:
            ef.append(f"{label}: its baseline is not the one sealed in the Control Artifact.")
        # Only a conforming envelope is recomputed.
        v2 = _check_evaluation_v2(sa, c, bundle.payloads, ctl, good, label, None if sa.conformance else engine,
                                  budget, signed) if is_v2 else None
        if v2 is not None:
            ef.extend(v2.findings)
            eval_notes.extend(v2.notes)

        controls = [ControlResult(_str(x.get("id")) or "", _str(x.get("result")) or "", _str(x.get("detail")))
                    for x in (sa.env.get("controls") if isinstance(sa.env.get("controls"), list) else [])
                    if isinstance(x, dict)]
        valid = (signature_valid and c.timestamp_ok and c.objects_complete and not sa.conformance
                 and subject_bound and control_set_matches and baseline_matches is not False
                 and (v2 is None or not v2.findings))
        # The comparison's facts are reported only for an evaluation found valid (v3 §7): a rejected one says nothing.
        member = (_obj((_obj(sa.env.get("policy")) or {}).get("enforcement")) or {}) if is_v3_policy and valid else {}
        evaluations.append(AgentEvaluationVerdict(
            evidence_id=sa.evidence_id, verifier_id=sa.actor_id, verifier_version=sa.actor_version,
            subject_bound=subject_bound, control_set_digest_matches=control_set_matches,
            baseline_digest_matches=baseline_matches, signature_valid=signature_valid,
            timestamp_valid=c.timestamp_ok, timestamp_gen_time=c.gen_time, objects_complete=c.objects_complete,
            valid=valid,
            well_formed=not sa.conformance, signer=signer, certificate=c.certificate,
            overall=_str(sa.env.get("overall")), controls=controls, findings=ef,
            schema_version=_str(sa.env.get("schemaVersion")), kind=kind,
            policy_status=v2.policy_status if v2 else None, policy_state=v2.state if v2 else None,
            facts_match=v2.facts_match if v2 else None, policy_digests_match=v2.digests_match if v2 else None,
            results_recomputed=v2.results_recomputed if v2 else False,
            enforcement_recomputed=v2.enforcement_recomputed if v2 else False,
            enforcement_comparison=_str(member.get("comparison")), enforcement_result=_str(member.get("result")),
            sealed_for=_sealed_for_of(sa.jws),
            qualified_timestamps_required=v2.qualified_required if v2 else False,
            qualified_timestamps_met=v2.qualified_met if v2 else None,
            supersedes=_str((_obj(sa.env.get("supersedes")) or {}).get("evidenceId"))))

    # v2 §6: evaluations are append-only; the current one of a kind is the one no valid evaluation supersedes.
    superseded = {_normalize_id(e.supersedes) for e in evaluations if e.valid and e.supersedes is not None}
    evaluations = [replace(e, current=False) if e.evidence_id is not None and _normalize_id(e.evidence_id) in superseded
                   else e for e in evaluations]
    current_by_kind: dict[str, int] = {}
    for e in evaluations:
        if e.valid and e.current and e.kind is not None:
            current_by_kind[e.kind] = current_by_kind.get(e.kind, 0) + 1
    for k, count in current_by_kind.items():
        if count > 1:
            warnings.append(f"{count} valid {k} evaluations each claim to be current: none supersedes the others.")

    # A timestamp proves time only if its TSA is trusted (§8); the signature service reports that per timestamp.
    timestamped = [(lb, ck) for lb, ck in ([("control artifact", ctl_check)] if ctl_check is not None else [])
                   + stamped + evaluation_checks
                   if ck.timestamp_ok and (ck.tsa_trust or "") not in _TRUSTED_TSA]
    if timestamped:
        trusts: list[str] = []
        for _, ck in timestamped:
            t = ck.tsa_trust if ck.tsa_trust is not None else "not reported"
            if t not in trusts:
                trusts.append(t)
        warnings.append(f"TSA trust not established for the timestamps of: {', '.join(lb for lb, _ in timestamped)} "
                        f"(trust: {', '.join(trusts)}).")

    # §3: consistency is not identity. Without pinned signers, say so unless the chain is trusted.
    if expected_signers is None:
        seen_trust: list[str] = []
        for cert in certificates:
            if cert.trust not in _TRUSTED_CHAINS and cert.trust not in seen_trust:
                seen_trust.append(cert.trust)
                warnings.append(f"The signing certificate does not chain to a trusted root (trust: {cert.trust}) and no "
                                f"expected signers were given: the run is consistent, but the verdict does not "
                                f"establish who produced it.")

    # §3.1: a shared certificate names its owner, not the organisation that used it.
    shared = run_mark is not None or shared_certificate
    if shared and None in marks:
        warnings.append("Sealed with a certificate that several organisations share: this shows who owns the certificate, "
                        "not which organisation made the run.")

    verdict = "run_invalid" if "bad" in checks.values() else "run_finalized" if end is not None else "run_open"
    # The reference form is reported, never judged (v2 §5.4): a note, not a warning, and no check state changes.
    all_signatures = ([bundle.control_artifact.signature] if bundle.control_artifact is not None else []) + \
        [a.signature for a in bundle.artifacts] + [e.signature for e in bundle.evaluations]
    legacy = sum(1 for j in all_signatures if strict_envelope_reference(j) == LEGACY_REFERENCE)
    notes = ([f"{legacy} of {len(all_signatures)} artifact(s): {LEGACY_DIAGNOSTIC}."] if legacy else [])
    if shared and None not in marks and sig_ok:
        notes.append("Sealed with a certificate that several organisations share. Every seal carries the same "
                     "organisation mark, so one organisation made the whole run; the mark does not say which.")
    notes += eval_notes
    model_steps = [st for st in (_obj(g.env.get("step")) for g in good)
                   if st is not None and _str(st.get("type")) == "model_output"]
    return AgentRunVerificationResult(
        verdict=verdict, checks=checks, binding=binding, findings=findings, warnings=warnings,
        disposition=disposition, agent_id=reference.actor_id if reference else None,
        agent_version=reference.actor_version if reference else None, correlation_id=correlation,
        missing_seqs=missing,
        timestamps=AgentRunTimestampSummary(len(arts), ts_required, ts_present, ts_valid, anchor_valid, policy,
                                            policy_signed),
        certificates=certificates, control=control, artifacts=verdicts, evaluations=evaluations,
        fingerprint=_safe_fingerprint(bundle), signer=run_signer, organisation_mark=run_mark if all(m == run_mark for m in marks) else None, control_sealed_before_run=sealed_before_run,
        event_times_plausible=plausible, notes=notes, enforcement_findings=enforcement_findings,
        model_calls=len(model_steps),
        model_calls_with_vendor_refs=sum(1 for st in model_steps
                                         if isinstance(st.get("vendorRefs"), list) and st["vendorRefs"]))


def _n(v: Any) -> str:
    """How .NET interpolates null: as empty."""
    return "" if v is None else str(v)


def _safe_fingerprint(bundle: AgentRunBundle) -> Optional[str]:
    try:
        return bundle_fingerprint(bundle)
    except Exception:  # noqa: BLE001 — not valid I-JSON: undefined (§8.2); the run is invalid anyway
        return None


def bundle_fingerprint(bundle: AgentRunBundle) -> str:
    """The deterministic bundle fingerprint (common rules §8.2).

    :raises ValueError: the evidence is not valid I-JSON: the fingerprint is undefined."""
    every = list(bundle.artifacts) + list(bundle.evaluations) + \
        ([bundle.control_artifact] if bundle.control_artifact else [])
    if not all(_is_i_json(a.envelope) and _is_i_json(a.signature) for a in every):
        raise ValueError("The fingerprint is undefined for evidence that is not valid I-JSON (§8.2).")

    def one(a: AgentRunArtifact) -> dict:
        return {"e": hash_bytes(canonicalize(a.envelope)), "s": hash_bytes(canonicalize(a.signature)),
                "d": dict(sorted(a.object_digests.items()))}
    arts = []
    for a in bundle.artifacts:
        chain = a.envelope.get("chain")
        raw = chain.get("seq") if isinstance(chain, dict) else None
        seq = _int(raw)
        arts.append({"seq": seq if seq is not None and seq >= 0 else -1, **one(a)})
    arts.sort(key=lambda x: (x["seq"], x["e"]))
    evals = sorted((one(e) for e in bundle.evaluations), key=lambda x: x["e"])
    payloads = [{"uri": u, "sha256": hash_bytes(bundle.payloads[u])} for u in sorted(bundle.payloads, key=utf16_key)]
    return hash_bytes(canonicalize({
        "format": BUNDLE_FORMAT,
        "artifacts": arts,
        "control": one(bundle.control_artifact) if bundle.control_artifact else None,
        "evaluations": evals,
        "payloads": payloads,
    }))
