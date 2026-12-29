"""SigillClient — seal and verify AI evidence envelopes.

Public API mirrors the .NET interface ISigillAiEvidenceClient. The seal() / verify()
flow is the surface 95% of consumers should ever need.
"""
from __future__ import annotations

import base64
import copy
import json
import logging
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Mapping, NamedTuple, Optional, Protocol

import httpx

from sigill_sdk import _pdf
from sigill_sdk._agent_run import AgentRun, ControlEvaluation
from sigill_sdk._agent_tree import (
    AgentRunTreeBundle,
    AgentRunTreeOptions,
    AgentRunTreeVerificationResult,
    verify_agent_run_tree,
)
from sigill_sdk._agent_types import (
    AgentDefinition,
    AgentDelegation,
    AgentIndexResult,
    AgentRunArtifact,
    AgentRunBundle,
    AgentRunDelivery,
    ControlEvaluationRequest,
)
from sigill_sdk._agent_verify import AgentRunVerificationResult, remote_verifier, verify_agent_run
from sigill_sdk._policy_engine import PolicyEngine
from sigill_sdk._canonical import canonicalize, compute_envelope_hash, hash_bytes
from sigill_sdk._envelope import (
    AiEvidenceEnvelopeInput,
    SealedAiEvidenceEnvelope,
)
from sigill_sdk._references import (
    LEGACY_DIAGNOSTIC,
    EnvelopeReferenceForm,
    classify,
    digest_key_for,
    is_reserved,
    pqc_pars_mismatch,
    strict_signed_pars,
)
from sigill_sdk._connection import Connection, ConnectionCheck, SystemKey, is_system_key, key_from
from sigill_sdk._errors import (
    HashMismatch,
    InvalidProof,
    PdfUnsupported,
    SigillError,
    SigillKeyRefused,
    TimestampUnavailable,
)
from sigill_sdk._evidence_v2 import (
    ENVELOPE_URI,
    EvidenceV2Artifact,
    EvidenceV2ObjectVerdict,
    EvidenceV2Payload,
    EvidenceV2VerificationResult,
    build_envelope_and_request_objects,
    has_ml_dsa_signer,
)
from sigill_sdk._sign_objects import (
    ObjectsVerificationResult,
    SignHashesResult,
    SignedObjectDigest,
    build_sign_hashes_body,
    parse_objects_verdict,
)
from sigill_sdk._tsr import parse_tsr
from sigill_sdk._verify import (
    AiEvidenceVerificationResult,
    CadesVerifyResult,
    JadesVerifyResult,
    PqcVerifyInfo,
    VerificationIssue,
    VerificationIssueKind,
)


DEFAULT_BASE_URL = "https://api.sigill.ai"


def _map_detached_verify(node: dict) -> dict:
    """Shared field extraction for the CAdES and JAdES branches of
    /seal/verify-hash — the two verifiers report the same dimensions."""
    cert = node.get("certificate") or {}
    ts   = node.get("timestamp") or {}
    hash_match      = bool(node.get("hashMatch", False))
    signature_valid = bool(node.get("signatureValid", False))
    error           = node.get("error")
    qual_src        = ts.get("qualificationSource", "none")

    post_quantum = None
    pq = node.get("postQuantum") or {}
    if pq.get("present"):
        post_quantum = PqcVerifyInfo(
            present         = True,
            valid           = bool(pq.get("valid", False)),
            signature_valid = bool(pq.get("signatureValid", False)),
            content_bound   = pq.get("contentBound", "not_checked"),
            trusted         = pq.get("trusted", "not_evaluated"),
            algorithm       = pq.get("algorithm", "ml-dsa-87"),
        )

    return {
        "is_valid":        hash_match and signature_valid and error is None,
        "hash_match":      hash_match,
        "signature_valid": signature_valid,
        "signer":          cert.get("subject"),
        "trust":           cert.get("trust"),
        "tsa_name":        ts.get("tsaName"),
        "gen_time":        ts.get("genTime"),
        "qualified":       qual_src not in (None, "none"),
        "error":           error,
        "warnings":        list(node.get("warnings") or []),
        "post_quantum":    post_quantum,
    }


@dataclass(frozen=True)
class PreparedPadesPdf:
    """Output of prepare_pades(): the PDF with its placeholder signature
    revision appended, plus the ByteRange digest that will be signed.

    ``prepared_pdf`` is the crash checkpoint: persist it before calling
    seal_prepared_pades() and a pipeline that dies after the server signed can
    later finish locally — re-fetch the CMS with get_seal_cms() (requires the
    tenant's "Store PAdES seal data" escrow setting) and call complete_pades().
    Everything needed to resume is re-derived from these bytes; no other state
    must survive the crash."""

    prepared_pdf: bytes
    """The original PDF plus the appended placeholder signature revision."""

    hash_hex: str
    """Lowercase SHA-256 hex of the declared ByteRange — what gets signed."""


@dataclass(frozen=True)
class EvidenceRecord:
    """The newest evidence record for an artifact hash, as recorded for the
    authenticated tenant (GET /api/transactions/by-hash/{hash}).

    The natural CI gate: ``cert_not_after`` is the evidence's renewal horizon —
    the moment the active timestamp token's TSA certificate expires. A pipeline
    can fail a release when the artifact has no record, or when the horizon is
    closer than the policy allows."""

    transaction_id: str
    hash: str
    hash_algorithm: str | None
    gen_time: str | None
    created_at: str
    tsa_name: str | None
    label: str | None
    cert_not_before: str | None
    cert_not_after: str | None
    is_restamp: bool
    has_tsr: bool


@dataclass(frozen=True)
class PublicLookupResult:
    """Result of a public existence check (GET /api/lookup/{hash}).

    Discoverability is opt-in per tenant/evidence: lookup() returning None
    means "no publicly disclosed record" — deliberately indistinguishable from
    "never stamped". Records carry cryptographic facts only (no labels, no
    tenant identity), in the server's camelCase shape."""

    count: int
    latest: dict
    records: list[dict]


@dataclass(frozen=True)
class PadesSealResult:
    """Result of a delegated PAdES seal — seal_pades().

    The input PDF's bytes never left the machine — only the ByteRange digest
    was transmitted.

    Post-quantum hybrid sealing is deliberately absent here: the PAdES baseline
    profile (ETSI EN 319 142-1) allows a single SignerInfo in the embedded CMS,
    so the ML-DSA-87 hybrid stays on the detached CAdES/JAdES formats until an
    ETSI PQC PAdES profile exists.
    """

    sealed_pdf: bytes
    """The sealed PDF: the original plus the appended signature revision(s)."""

    operation_id: str
    """UUID of the seal operation as recorded in the Sigill dashboard."""

    format: str
    """'pades-bes' | 'pades-b-t' | 'pades-b-lt' | 'pades-b-lta'."""

    timestamped_by: str | None
    """Name of the TSA that timestamped the signature, or None."""

    qualified: bool
    """True when an eIDAS-qualified TSA produced the signature timestamp."""


class ISigillAiEvidenceClient(Protocol):
    """The contract; the concrete SigillClient implements it.

    Mirrors the C# ISigillAiEvidenceClient interface from the spec."""

    def seal(
        self,
        envelope: AiEvidenceEnvelopeInput,
        external_payloads: Mapping[str, bytes] | None = None,
        *,
        tsa_slug: str = "auto",
        qualified: bool = False,
        tags: list[str] | None = None,
    ) -> SealedAiEvidenceEnvelope: ...

    def seal_cades(
        self,
        data: bytes,
        certificate_id: str,
        *,
        label: str | None = None,
        qualified: bool = False,
        pqc: bool = False,
        tags: list[str] | None = None,
        reminders: str | None = None,
        reminder_days: int | None = None,
    ) -> bytes: ...

    def seal_jades(
        self,
        data: bytes,
        certificate_id: str,
        *,
        label: str | None = None,
        qualified: bool = False,
        pqc: bool = False,
        content_type: str | None = None,
        tags: list[str] | None = None,
        reminders: str | None = None,
        reminder_days: int | None = None,
    ) -> bytes: ...

    def verify_jades(
        self,
        data: bytes,
        jades: bytes,
        *,
        tsr: bytes | None = None,
    ) -> JadesVerifyResult: ...

    def seal_pades(
        self,
        pdf: bytes,
        certificate_id: str,
        *,
        label: str | None = None,
        qualified: bool = False,
        ltv: bool = True,
        allow_upload_fallback: bool = False,
        signer_name: str | None = None,
        reason: str | None = None,
        location: str | None = None,
        reminders: str | None = None,
        reminder_days: int | None = None,
        tags: list[str] | None = None,
    ) -> PadesSealResult: ...

    def verify_cades(
        self,
        data: bytes,
        p7s: bytes,
        *,
        tsr: bytes | None = None,
    ) -> CadesVerifyResult: ...

    def verify(
        self,
        envelope: SealedAiEvidenceEnvelope,
        external_payloads: Mapping[str, bytes] | None = None,
    ) -> AiEvidenceVerificationResult: ...


_INDEX_MAX_BODY = 64 * 1024
_INDEX_CODE = re.compile(r"[a-z0-9_]{1,64}")  # an index error code is reported only when it is a plain identifier


class _IndexAnswer(NamedTuple):
    outcome: str            # ok | pending | rejected
    run_id: Optional[str]
    error: Optional[str]    # built from the status, a plain error code, or an exception type name only
    code: Optional[str]
    status: Optional[str]   # indexed | exists, when accepted
    answered: bool = True   # False: no answer (a transport failure, or the deadline passed)


_retry_sleep = time.sleep


class SigillClient:
    """Concrete implementation of ISigillAiEvidenceClient.

    Construct once per process and share it between threads. Constructing it calls nobody, so a program starts also
    when Sigill is down; :meth:`check_connection` tells whether the key works.

    :param api_key: the system's key (``sgk_…``), by default read from the environment variable ``SIGILL_KEY``. An API
        key still works until 31 January 2027.
    :param timeout: seconds one call may take in all, trying again included. After that it raises
        :class:`SigillUnreachable`.
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 30.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        key = key_from(api_key, http_client)
        system = SystemKey(key) if key is not None and is_system_key(key) else None
        if key is not None and system is None and not key.startswith("eyJ"):  # a login token is no API key
            logging.getLogger("sigill_sdk").warning("Sigill: API keys stop after 31 January 2027. Connect this system under Connections at "
                         "sigill.ai and use its own key instead.")
        http = http_client or httpx.Client(
            base_url=self._base_url,
            headers={} if system else {"Authorization": f"Bearer {key}"},
            timeout=timeout,
        )
        # Signed for this address and no other: what one server is sent cannot be used at another.
        audience = str(http.base_url).rstrip("/") or self._base_url
        self._http = Connection(http, system, audience, lambda s: _retry_sleep(s))
        self._owns_http = http_client is None

    @classmethod
    def for_checking(cls, *, base_url: str = DEFAULT_BASE_URL, timeout: float = 30.0) -> SigillClient:
        """A client for whoever is handed a file to check: no account and no key. It can verify runs, envelopes and seals,
        and look up published artifacts. Everything else raises :class:`SigillKeyRefused` before anything is sent.
        A key in ``SIGILL_KEY`` is not used."""
        client = cls.__new__(cls)
        client._base_url = base_url.rstrip("/")
        http = httpx.Client(base_url=client._base_url, timeout=timeout)
        client._http = Connection(http, None, client._base_url, lambda s: _retry_sleep(s), checks_only=True)
        client._owns_http = True
        return client

    def check_connection(self) -> ConnectionCheck:
        """Does the key work, and is Sigill there? For the start of a program: never raises, waits at most about ten
        seconds, and writes a warning to the ``sigill_sdk`` log when the answer is no."""
        return self._http.check()

    def access_token(self) -> str:
        """Access to Sigill's API for a call this SDK does not make, as ``Authorization: Bearer <token>``. It lasts 15
        minutes at the most, so ask again for every job. Keep it out of logs. The command ``sigill-access-token`` prints it."""
        return self._http.access_token()

    # ------------------------------------------------------------------ seal

    def seal(
        self,
        envelope: AiEvidenceEnvelopeInput,
        external_payloads: Mapping[str, bytes] | None = None,
        *,
        tsa_slug: str = "auto",
        qualified: bool = False,
        label: str | None = None,
        tags: list[str] | None = None,
    ) -> SealedAiEvidenceEnvelope:
        """Seal an envelope: populate hash refs, hash the canonical form, attach a proof.

        :param envelope: an AiEvidenceEnvelopeV1-shaped dict produced by EnvelopeBuilder
            or assembled by hand. Will not be mutated.
        :param external_payloads: bytes for any payloadRef whose ``hash`` is not already
            populated. Keyed by the ``ref`` value. Bytes ARE hashed and the hash is
            written into the envelope before sealing.
        :param tsa_slug: which TSA to use. Defaults to ``"auto"`` (round-robin with
            failover, recommended). Passing a specific slug pins it.
        :param qualified: request an eIDAS-qualified timestamp instead of a standard one.
        :param label: human-readable label shown in the Sigill dashboard. Defaults to
            ``activity.name`` from the envelope when not supplied.
        :param tags: evidence tags attached at creation — the grouping/filter
            dimension of the Sigill evidence store (≤10 per evidence, ≤40 chars).
            Not part of the canonical envelope; does not affect the hash.
        """
        env = copy.deepcopy(envelope)
        external_payloads = external_payloads or {}

        # 1. Populate hashes for any payload refs whose bytes were supplied.
        self._populate_payload_hashes(env, external_payloads)

        # 2. Set integrity.canonicalization (required before computing the hash).
        env.setdefault("integrity", {})
        env["integrity"]["canonicalization"] = "RFC8785"
        # Ensure envelopeHash is absent before computing — defensive.
        env["integrity"].pop("envelopeHash", None)
        env.pop("proofs", None)

        # 3. Canonicalize and compute the envelope hash.
        digest_hex, canonical_bytes = compute_envelope_hash(env, alg="SHA-256")
        env["integrity"]["envelopeHash"] = {
            "alg": "SHA-256",
            "hex": digest_hex,
        }

        # 4. Stamp the envelope hash via Sigill /tsa/stamp-hash. Only the SHA-256 digest
        # leaves the machine — the canonical bytes never do. RFC 3161 compliant.
        # If every TSA in the rotation fails, Sigill returns 502 and we raise
        # TimestampUnavailable. The envelope hash is already correct in `env`, so a
        # caller that catches the exception still has access to the unsealed envelope
        # (via the original input) and can decide whether to retry, fall back, or
        # persist unsealed and seal asynchronously later.
        resolved_label = label if label is not None else (
            envelope.get("activity", {}).get("name")
        )
        proof = self._stamp(digest_hex, tsa_slug=tsa_slug, qualified=qualified,
                            label=resolved_label, tags=tags)
        env["proofs"] = [proof]
        return env

    # ------------------------------------------------------------- seal_cades

    def seal_cades(
        self,
        data: bytes,
        certificate_id: str,
        *,
        label: str | None = None,
        qualified: bool = False,
        pqc: bool = False,
        tags: list[str] | None = None,
        reminders: str | None = None,
        reminder_days: int | None = None,
    ) -> bytes:
        """CAdES-seal arbitrary data via /seal/sign-hash.

        Only digests are transmitted — the original document never leaves the
        machine. Returns the raw DER-encoded detached CAdES signature (.p7s bytes).

        :param data: the document bytes to seal.
        :param certificate_id: UUID of the active seal certificate.
        :param label: human-readable label shown in the Sigill dashboard.
        :param qualified: request a qualified timestamp on the signature.
        :param pqc: also add a post-quantum ML-DSA-87 (FIPS 204) signer in the same
            CMS — one .p7s, both signers independently verifiable. The SHA-512 digest
            is computed locally and sent as the ML-DSA signer's messageDigest; content
            still never leaves the machine. Requires a platform PQC cert server-side.
        :param tags: evidence tags attached at creation (≤10 per evidence, ≤40 chars).
        :param reminders: expiry-reminder policy for the created evidence:
            "inherit" (default), "on", or "off" (muted).
        :param reminder_days: reminder threshold override (30/60/90/180) when "on".
        :raises httpx.HTTPStatusError: for 4xx/5xx API errors.
        """
        hash_hex = hash_bytes(data, alg="SHA-256")
        body: dict = {
            "hashHex": hash_hex,
            "certificateId": str(certificate_id),
            "qualified": qualified,
        }
        if label is not None:
            body["label"] = label
        if tags:
            body["tags"] = list(tags)
        if reminders is not None:
            body["reminders"] = reminders
        if reminder_days is not None:
            body["reminderDays"] = reminder_days
        if pqc:
            body["pqc"] = True
            body["hashHex512"] = hash_bytes(data, alg="SHA-512")
        resp = self._http.post("/seal/sign-hash", json=body)
        resp.raise_for_status()
        return resp.content

    # ------------------------------------------------------------- seal_jades

    def seal_jades(
        self,
        data: bytes,
        certificate_id: str,
        *,
        label: str | None = None,
        qualified: bool = False,
        pqc: bool = False,
        content_type: str | None = None,
        tags: list[str] | None = None,
        reminders: str | None = None,
        reminder_days: int | None = None,
    ) -> bytes:
        """JAdES-seal data via /seal/sign-hash with ``format: "jades"``.

        The ETSI signature format for JSON (TS 119 182-1) — the natural fit for
        JSON/JSONL content such as AI evidence and agent logs. Only digests are
        transmitted; returns the detached ``.jades.json`` artifact bytes. The
        seal covers the exact bytes — re-serializing the JSON breaks it by design.

        :param data: the exact bytes to seal (e.g. a canonicalized envelope).
        :param certificate_id: UUID of the active seal certificate.
        :param label: human-readable label shown in the Sigill dashboard.
        :param qualified: request a qualified timestamp on the signature.
        :param pqc: also add a post-quantum ML-DSA-87 signer as a second JWS
            ``signatures[]`` entry (RFC 9964) — same hybrid model as CAdES.
        :param content_type: MIME type recorded in the JAdES sigD, e.g.
            ``application/json``.
        :raises httpx.HTTPStatusError: for 4xx/5xx API errors.
        """
        body: dict = {
            "hashHex": hash_bytes(data, alg="SHA-256"),
            "certificateId": str(certificate_id),
            "qualified": qualified,
            "format": "jades",
        }
        if label is not None:
            body["label"] = label
        if content_type is not None:
            body["contentType"] = content_type
        if tags:
            body["tags"] = list(tags)
        if reminders is not None:
            body["reminders"] = reminders
        if reminder_days is not None:
            body["reminderDays"] = reminder_days
        if pqc:
            body["pqc"] = True
            body["hashHex512"] = hash_bytes(data, alg="SHA-512")
        resp = self._http.post("/seal/sign-hash", json=body)
        resp.raise_for_status()
        return resp.content

    # ----------------------------------------------------------- verify_jades

    def verify_jades(
        self,
        data: bytes,
        jades: bytes,
        *,
        tsr: bytes | None = None,
    ) -> JadesVerifyResult:
        """Verify a detached JAdES signature via POST /seal/verify-hash.

        Hash-only: the original content never leaves the machine. The endpoint
        routes on the artifact bytes (JSON text → JAdES, DER → CAdES); the
        ``p7sBase64`` field doubles as the artifact carrier.

        :param data: the original bytes that were sealed.
        :param jades: the detached JAdES artifact bytes (.jades.json).
        :param tsr: optional standalone RFC 3161 timestamp response bytes (.tsr).
        :raises httpx.HTTPStatusError: for 4xx/5xx API errors.
        """
        import base64
        body_json: dict = {
            "hashHex":   hash_bytes(data, alg="SHA-256"),
            "hashHex512": hash_bytes(data, alg="SHA-512"),
            "p7sBase64": base64.b64encode(jades).decode(),
        }
        if tsr is not None:
            body_json["tsrBase64"] = base64.b64encode(tsr).decode()
        resp = self._http.post("/seal/verify-hash", json=body_json)
        resp.raise_for_status()
        return JadesVerifyResult(**_map_detached_verify(resp.json().get("jades", {})))

    # ------------------------------------------------------ seal_evidence_v2

    def seal_evidence_v2(
        self,
        envelope: dict,
        payloads: list[EvidenceV2Payload],
        certificate_id: str,
        *,
        qualified: bool = False,
        pqc: bool = False,
        label: str | None = None,
        tags: list[str] | None = None,
        reminders: str | None = None,
        reminder_days: int | None = None,
    ) -> EvidenceV2Artifact:
        """Seal an AI evidence v2 record — the blind multi-object JAdES contract.

        The SDK canonicalizes the envelope (RFC 8785), hashes it and every
        payload locally, and sends *digests and opaque URIs only* to
        ``POST /seal/sign-hashes``; neither the envelope nor any content ever
        leaves the machine. The returned JAdES JWS is assembled with the
        envelope into the self-contained ``{envelope, signature}`` artifact —
        client-side, because no artifact ever exists server-side.

        ``envelope`` carries the descriptive fields (purpose, actor, activity,
        model, …); the SDK fills identity defaults when absent and OWNS
        ``objects[]``, deriving it from ``payloads`` so the envelope list and
        the signed object list are aligned by construction. With ``pqc=True``,
        SHA-512 digests are computed alongside and an ML-DSA-87 hybrid signer
        is added.

        :raises SigillError: on invalid roles, reserved or duplicate URIs
            (before any network call), or an API error.
        """
        env, request_objects = build_envelope_and_request_objects(
            envelope, payloads, pqc=pqc
        )

        # The envelope is hashed AS-IS (no v1 field-stripping — spec §4).
        canonical = canonicalize(env)
        envelope_hash_hex = hash_bytes(canonical)

        # Delegate to the profile-agnostic tier. envelope_content_type stays
        # unset on purpose: the AI-evidence profile is pinned to its own cty
        # (the platform default) — that is the profile discriminator (spec §5.2).
        result = self.sign_object_hashes(
            envelope_hash_hex,
            [
                SignedObjectDigest(
                    uri=o["uri"],
                    hash_hex=o["hashHex"],
                    hash_hex512=o.get("hashHex512"),
                    content_type=o.get("contentType"),
                )
                for o in request_objects
            ],
            certificate_id,
            envelope_hash_hex512=hash_bytes(canonical, alg="SHA-512") if pqc else None,
            qualified=qualified,
            pqc=pqc,
            label=label,
            tags=tags,
            reminders=reminders,
            reminder_days=reminder_days,
        )

        # The artifact exists only here — Sigill never saw the envelope.
        return EvidenceV2Artifact(
            envelope=env, signature=result.signature, envelope_hash_hex=envelope_hash_hex
        )

    # --------------------------------------------------- sign_object_hashes

    def sign_object_hashes(
        self,
        envelope_hash_hex: str,
        objects: list[SignedObjectDigest],
        certificate_id: str,
        *,
        envelope_content_type: str | None = None,
        envelope_hash_hex512: str | None = None,
        qualified: bool = False,
        pqc: bool = False,
        label: str | None = None,
        tags: list[str] | None = None,
        reminders: str | None = None,
        reminder_days: int | None = None,
        timestamp: bool = True,
        idempotency_key: str | None = None,
        _reused_uris: frozenset[str] | None = None,
    ) -> SignHashesResult:
        """Sign a multi-object record by digests — the profile-agnostic tier
        beneath :meth:`seal_evidence_v2` (spec §2/§12).

        The caller supplies the digest of its own envelope (signed as object 0;
        the signing service names it ``sigD.pars[0]``) and a digest + opaque
        URI per content object (spec §3.1 production profile, e.g.
        ``objects/<uuid>``), and may set ``envelope_content_type`` — the profile
        discriminator (spec §5.2) — so sibling profiles sign through the same
        blind mechanism without being presented as AI evidence. Content never
        travels; the caller assembles its own artifact from the returned JWS.

        ``timestamp=False`` seals B-B (signature only), for records anchored
        later by a timestamped successor, such as the steps of an agent run.

        With ``idempotency_key`` a transient failure (no answer, a timeout,
        408, 429, 5xx, or the same request still sealing) is repeated with the
        same key: up to 5 attempts with about 10 seconds of waiting between
        them in all. The service answers a repeat with the seal it recorded,
        so a repeat never produces a second signature (agent profiles common
        §6.2).

        :raises SigillError: on invalid digests, reserved or duplicate URIs
            (before any network call), or an API error.
        """
        body = build_sign_hashes_body(
            envelope_hash_hex,
            list(objects),
            certificate_id,
            envelope_content_type=envelope_content_type,
            envelope_hash_hex512=envelope_hash_hex512,
            qualified=qualified,
            pqc=pqc,
            label=label,
            tags=tags,
            reminders=reminders,
            reminder_days=reminder_days,
            timestamp=timestamp,
            reused_uris=_reused_uris,
        )
        resp = self._http.post("/seal/sign-hashes", json=body,
                               headers={"Idempotency-Key": idempotency_key} if idempotency_key else None)
        if resp.status_code >= 400:
            raise SigillError(f"Blind sealing failed ({resp.status_code}): {resp.text}")
        raw = resp.json()
        signature = raw.get("signature")
        if not isinstance(signature, dict):
            raise SigillError("The sealing response did not carry a JWS signature object.")
        return SignHashesResult(
            signature=signature,
            operation_id=raw.get("operationId"),
            format=raw.get("format"),
            timestamped_by=raw.get("timestampedBy"),
            qualified=bool(raw.get("qualified")),
            pqc=bool(raw.get("pqc")),
            raw=raw,
        )

    # ---------------------------------------------------- verify_evidence_v2

    def verify_evidence_v2(
        self,
        artifact: EvidenceV2Artifact,
        payloads: dict[str, bytes] | None = None,
        *,
        required_roles: list[str] | None = None,
    ) -> EvidenceV2VerificationResult:
        """Verify an AI evidence v2 artifact via the blind (public)
        ``POST /seal/verify-objects`` endpoint.

        Only digests travel: the envelope digest is recomputed locally with
        RFC 8785 and supplied payload bytes are hashed locally, keyed by their
        URIs. For hybrid seals the SHA-512 map is sent automatically — a
        hybrid seal can only reach ``complete`` when the ML-DSA commitment
        verifies too, and that rule is also enforced client-side in
        :attr:`EvidenceV2VerificationResult.ok`.
        """
        payloads = payloads or {}
        # The envelope digest is always the SDK's own JCS of artifact.envelope: a payload supplied under either
        # envelope reference would replace it and let an edited envelope verify against the original's digest.
        for key in payloads:
            if is_reserved(key):
                raise SigillError(
                    f"'{key}' is reserved for the envelope; the SDK computes its digest from the artifact itself."
                )

        # Only digests travel. The envelope digest is the entry for the envelope reference this signature carries
        # (sigill-envelope.json, or urn:sigill:envelope before v2.1 — spec §5.2 rule 2). Never both.
        canonical = canonicalize(artifact.envelope)
        envelope_key = digest_key_for(artifact.signature, lenient=False)
        digests = {envelope_key: hash_bytes(canonical)}
        for uri, data in payloads.items():
            digests[uri] = hash_bytes(data)

        digests512 = None
        if has_ml_dsa_signer(artifact.signature):
            digests512 = {envelope_key: hash_bytes(canonical, alg="SHA-512")}
            for uri, data in payloads.items():
                digests512[uri] = hash_bytes(data, alg="SHA-512")

        # The cryptographic dimension is the profile-agnostic tier's job …
        core = self.verify_object_hashes(artifact.signature, digests, digests512)

        # … and the envelope-layer checks below are this profile's (spec §7.1).
        issues: list[str] = []
        verdicts = [
            EvidenceV2ObjectVerdict(
                uri=v.uri,
                content_type=v.content_type,
                supplied=v.supplied,
                hash_match=v.hash_match,
            )
            for v in core.objects
        ]
        signed_uris = [v.uri for v in core.objects]

        # Envelope-layer checks — the SDK's job, on the SDK's copy (spec §7.1):
        # 1:1 order-preserving alignment between objects[] and pars[1…].
        envelope_uris = [
            o.get("uri") or "" for o in artifact.envelope.get("objects") or []
        ]
        # The signed object list comes ONLY from one structurally valid classical header (pars, in signed order). No
        # fallback: an unreadable header, several classical entries or a missing pars fail alignment.
        signed_pars = strict_signed_pars(artifact.signature)
        envelope_form = classify(signed_pars[0] if signed_pars else None)
        signed_payload_uris = signed_pars[1:] if signed_pars else []
        if signed_pars is None:
            issues.append("The signature does not carry exactly one classical entry with a readable sigD.pars.")
        elif envelope_form is EnvelopeReferenceForm.INVALID:
            issues.append(
                "The signature's first sigD object is not an envelope reference (sigill-envelope.json or urn:sigill:envelope)."
            )
        pqc_mismatch = pqc_pars_mismatch(artifact.signature)
        if pqc_mismatch:
            issues.append("The ML-DSA signature's sigD.pars differ from the classical signature's (spec §5.2 rule 5).")
        reserved_object = any(is_reserved(u) for u in envelope_uris)
        if reserved_object:
            issues.append("The envelope's objects[] use a reserved envelope reference as an object URI.")
        alignment_ok = (
            envelope_form is not EnvelopeReferenceForm.INVALID
            and not reserved_object
            and not pqc_mismatch
            and envelope_uris == signed_payload_uris
        )
        if not alignment_ok:
            issues.append(
                "The envelope's objects[] do not align 1:1 (in order) with the signed sigD object list."
            )

        # Role coverage: the role must exist in the envelope AND its payload
        # must have been supplied and verified.
        missing_roles: list[str] = []
        if required_roles:
            verified_uris = {v.uri for v in verdicts if v.supplied and v.hash_match}
            for role in required_roles:
                covered = any(
                    o.get("role") == role and (o.get("uri") or "") in verified_uris
                    for o in artifact.envelope.get("objects") or []
                )
                if not covered:
                    missing_roles.append(role)
            if missing_roles:
                issues.append(
                    "Required role(s) not covered by a verified payload: "
                    + ", ".join(missing_roles)
                    + "."
                )

        # The hybrid dimension (including the defensive not_checked fallback
        # when the verifier returned no pqc verdict) is handled by the
        # profile-agnostic tier — its issues carry over verbatim.
        issues.extend(core.issues)

        return EvidenceV2VerificationResult(
            signature_valid=core.signature_valid,
            complete=core.complete,
            pqc=core.pqc,
            object_count=core.object_count,
            supplied_count=core.supplied_count,
            matched_count=core.matched_count,
            objects=verdicts,
            missing=list(core.missing),
            unreferenced=list(core.unreferenced),
            alignment_ok=alignment_ok,
            missing_roles=missing_roles,
            issues=issues,
            raw=core.raw,
            notes=[LEGACY_DIAGNOSTIC] if envelope_form is EnvelopeReferenceForm.LEGACY_URN else [],
        )

    # ------------------------------------------------- verify_object_hashes

    def verify_object_hashes(
        self,
        signature: dict,
        digests: Mapping[str, str] | None = None,
        digests512: Mapping[str, str] | None = None,
        *,
        tsr_base64: str | None = None,
    ) -> ObjectsVerificationResult:
        """Verify a multi-object seal by digests via the blind (public)
        ``POST /seal/verify-objects`` endpoint — the profile-agnostic tier
        beneath :meth:`verify_evidence_v2`.

        Digest maps are keyed by the signed pars URIs (the envelope digest
        rides under ``urn:sigill:envelope`` — no special case); for hybrid
        seals ``digests512`` must carry the SHA-512 map or the platform
        honestly reports pqc ``not_checked``. Returns per-object verdicts,
        missing/unreferenced URIs, and the compound
        :attr:`ObjectsVerificationResult.ok`; envelope-layer checks (schema,
        alignment, roles) remain the calling profile's job.
        """
        body: dict = {"signature": signature}
        if digests is not None:
            body["digests"] = dict(digests)
        if digests512 is not None:
            body["digests512"] = dict(digests512)
        if tsr_base64 is not None:
            body["tsrBase64"] = tsr_base64

        resp = self._http.post("/seal/verify-objects", json=body)
        if resp.status_code >= 400:
            raise SigillError(f"Blind verification failed ({resp.status_code}): {resp.text}")
        return parse_objects_verdict(
            resp.json(),
            hybrid=has_ml_dsa_signer(signature),
            had_digests512=digests512 is not None,
        )

    # ------------------------------------------------------------ agent runs

    def start_agent_run(self, agent: AgentDefinition, *, certificate_id: str, **options) -> AgentRun:
        """Opens a controlled agent run (``spec/agent-profiles-common-v1.md``):
        seals the Control Artifact, then ``run_start``. Options are those of
        :meth:`AgentRun.start`."""
        return AgentRun.start(self, agent, certificate_id=certificate_id, **options)

    def _index_agent_artifact(self, artifact: AgentRunArtifact,
                              control_set_document: bytes | None = None) -> AgentIndexResult:
        """Uploads a sealed Control Artifact with its policy control-set document to the organisation's evidence
        index — the transport of ``disclose_policy`` alone. It sends the artifact's signed envelope, signature and
        object digests, and the document. Returns a failed result instead of raising when the index refuses the
        upload or its answer is not an acceptance."""
        answer = self._index_send(artifact, control_set_document)
        return AgentIndexResult(answer.status, run_id=answer.run_id) if answer.outcome == "ok" else \
            AgentIndexResult("failed", error=answer.error)

    def _index_send(self, artifact: AgentRunArtifact, control_set_document: Optional[bytes] = None,
                    timeout: float = 10.0) -> "_IndexAnswer":
        """One artifact to the organisation's evidence index: its signed envelope, signature and object digests (and
        the policy document when given), within ``timeout`` seconds (see :meth:`_index_post` for what that bounds).
        Never raises.

        Accepted (``ok``) only for 200 or 201 with a JSON body whose ``status`` is ``indexed`` or ``exists`` and whose
        ``runId`` is a UUID. ``pending``: 408, 429, 5xx, a second 409 ``conflict``, no answer in time, or a failure
        while sending or reading. ``rejected``: any other answer — another 2xx, a 3xx (redirects are never followed, even by a client that would), a
        4xx. A first 409 ``conflict`` — a concurrent upload won — is retried at once, within the
        same time. The status decides; the body only refines it: 408, 429 and 5xx are pending whatever the body, any
        2xx that is not an acceptance (including a body over 64 KiB or one that does not parse) and any 3xx are
        rejected as ``unexpected_response``. The error is ``<status> unexpected_response`` for those, else the status
        followed by the index's code when the body was read whole and the code is a plain identifier
        (``^[a-z0-9_]{1,64}$``), else the status alone; for a failure while sending or reading, the name of the
        exception type."""
        body: dict = {"envelope": artifact.envelope, "signature": artifact.signature,
                      "objectDigests": dict(artifact.object_digests)}
        if control_set_document is not None:
            body["controlSet"] = base64.b64encode(control_set_document).decode("ascii")
        deadline = time.monotonic() + timeout
        for attempt in (1, 2):
            try:
                status, raw = self._index_post(body, deadline)
            except SigillKeyRefused:
                return _IndexAnswer("rejected", None, "401 key_refused", "key_refused", None)
            except Exception as e:  # noqa: BLE001 — a delivery failure never raises
                return _IndexAnswer("pending", None, type(e).__name__, None, None, answered=False)
            if status == 401 and attempt == 1 and self._http.renew():
                continue
            # The status decides; the body (when it was read whole, within 64 KiB) only refines it.
            unexpected = f"{status} unexpected_response"
            try:
                data = json.loads(raw) if raw is not None else None
            except Exception:  # noqa: BLE001 — a body that does not parse is no acceptance and carries no code
                data = None
            data = data if isinstance(data, dict) else {}
            if 200 <= status < 300:
                run_id = data.get("runId")
                try:
                    run_id = str(uuid.UUID(run_id)) if isinstance(run_id, str) else None
                except ValueError:
                    run_id = None
                if status in (200, 201) and data.get("status") in ("indexed", "exists") and run_id is not None:
                    return _IndexAnswer("ok", run_id, None, None, data["status"])
                return _IndexAnswer("rejected", None, unexpected, None, None)
            if status < 400:
                return _IndexAnswer("rejected", None, unexpected, None, None)
            code = data.get("code") if isinstance(data.get("code"), str) and _INDEX_CODE.fullmatch(data["code"]) \
                else None
            conflict = status == 409 and code == "conflict"
            if conflict and attempt == 1:
                continue
            transient = conflict or status in (408, 429) or status >= 500
            return _IndexAnswer("pending" if transient else "rejected", None,
                                f"{status} {code}" if code else str(status), code, None)
        raise AssertionError("unreachable")

    def _index_post(self, body: dict, deadline: float) -> tuple[int, Optional[bytes]]:
        """(status, body) of one POST, read as a stream against a monotonic ``deadline``; the body is None when it is
        over 64 KiB or content-encoded. Each wait for the server (connecting, sending, every read) is bounded by the time
        left, and the body as a whole by the deadline plus at most one read wait (TimeoutError). Not bounded as a
        whole: the response headers — a server that keeps sending header bytes with pauses shorter than the time left
        is not cut at the deadline."""
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("deadline")
        # follow_redirects=False whatever the caller's client says: an envelope never goes to another host.
        with self._http.stream("POST", "/api/agent-evidence/artifacts", json=body, timeout=left,
                               headers={"Accept-Encoding": "identity"}, follow_redirects=False) as resp:
            if resp.headers.get("content-encoding", "identity").lower() != "identity":
                return resp.status_code, None
            raw = bytearray()
            for chunk in resp.iter_bytes():  # identity-encoded, so these are the bytes as they arrive
                raw += chunk
                if len(raw) > _INDEX_MAX_BODY:
                    return resp.status_code, None
                if time.monotonic() > deadline:
                    raise TimeoutError("deadline")
            return resp.status_code, bytes(raw)

    def deliver_agent_run(self, bundle: AgentRunBundle) -> AgentRunDelivery:
        """Uploads a run's artifacts to the organisation's evidence index, so the run can be shown in Sigill: the
        Control Artifact, then the events by seq — each artifact's signed envelope, signature and object digests,
        never payloads, and not the policy document. Control Evaluations are not uploaded. Safe to repeat (an
        artifact already in the index is accepted again), works on a partial bundle, and stops at the first
        failure, which the result names. At most 10 s per artifact, except against a server that keeps sending
        header bytes with short pauses. Never raises for a refused or failed upload.

        :param bundle: the run, e.g. ``run.to_bundle()`` or a stored bundle."""
        if bundle is None:
            raise ValueError("bundle is required.")
        self._http.may_send("/api/agent-evidence/artifacts")
        items = ([("control artifact", bundle.control_artifact)] if bundle.control_artifact is not None else []) + \
            [(f"seq {a.seq}", a) for a in sorted(bundle.artifacts, key=lambda a: (a.seq is None, a.seq or 0))]
        run_id: Optional[str] = None
        for done, (where, artifact) in enumerate(items):
            answer = self._index_send(artifact)
            if answer.outcome != "ok":
                return AgentRunDelivery(answer.outcome, done, len(items) - done, run_id, f"{where}: {answer.error}")
            run_id = answer.run_id or run_id
        return AgentRunDelivery("delivered", len(items), 0, run_id, None)

    def seal_control_evaluation(self, request: ControlEvaluationRequest) -> AgentRunArtifact:
        """Seals a Control Evaluation of a finished run. See :class:`ControlEvaluation`."""
        return ControlEvaluation.seal(self, request)

    def verify_agent_run(self, bundle: AgentRunBundle, *, expected_signers: list[str] | None = None,
                         expected_evaluation_signers: list[str] | None = None,
                         engine: PolicyEngine | None = None) -> AgentRunVerificationResult:
        """Verifies an agent run bundle (common rules §8). The envelopes are
        read locally; each artifact's signature is checked through the blind
        ``POST /seal/verify-objects`` endpoint — digests only, never content.
        ``expected_signers`` pins the run to your sealing certificates'
        ``x5t#S256`` thumbprints (§3); ``expected_evaluation_signers`` does the
        same for Control Evaluations; ``engine`` recomputes policy evaluations' results."""
        return verify_agent_run(bundle, remote_verifier(self), expected_signers=expected_signers,
                                expected_evaluation_signers=expected_evaluation_signers, engine=engine)

    def start_child_agent_run(self, agent: AgentDefinition, delegation: AgentDelegation, *, certificate_id: str,
                              **options) -> AgentRun:
        """Opens a sub-agent run for a delegation its parent sealed
        (``spec/agent-delegation-v1.md``). See :meth:`AgentRun.start_child`."""
        return AgentRun.start_child(self, agent, delegation, certificate_id=certificate_id, **options)

    def verify_agent_run_tree(self, tree: AgentRunTreeBundle,
                              options: AgentRunTreeOptions | None = None) -> AgentRunTreeVerificationResult:
        """Verifies a run tree — a root run and its sub-agent runs
        (``spec/agent-delegation-v1.md`` §6) — through the blind
        ``POST /seal/verify-objects`` endpoint: digests only, never content."""
        return verify_agent_run_tree(tree, remote_verifier(self), options)

    # ------------------------------------------------------------- seal_pades

    def seal_pades(
        self,
        pdf: bytes,
        certificate_id: str,
        *,
        label: str | None = None,
        qualified: bool = False,
        ltv: bool = True,
        allow_upload_fallback: bool = False,
        signer_name: str | None = None,
        reason: str | None = None,
        location: str | None = None,
        reminders: str | None = None,
        reminder_days: int | None = None,
        tags: list[str] | None = None,
    ) -> PadesSealResult:
        """PAdES-seal a PDF via /seal/sign-pades-hash — delegated, hash-only.

        The signature revision (placeholder /Contents slot, ByteRange) is
        assembled locally by the incremental signer; only ByteRange digests are
        ever transmitted — the PDF itself never leaves the machine. The CMS is
        built server-side and embedded here.

        :param pdf: the PDF bytes to seal. Never mutated; never transmitted
            unless ``allow_upload_fallback`` triggers.
        :param certificate_id: UUID of the active seal certificate.
        :param label: human-readable label shown in the Sigill dashboard.
        :param qualified: use an eIDAS-qualified TSA for all timestamps in the seal.
        :param ltv: upgrade to PAdES B-LT / B-LTA when the server returns LTV
            material: embeds a Document Security Store (chain + OCSP) and a
            DocTimeStamp obtained via /tsa/stamp-hash. Note the DocTimeStamp
            consumes one timestamp from the tenant quota.
        :param allow_upload_fallback: when the local parser cannot handle this
            PDF's structure, upload it to POST /seal/sign and seal server-side
            (identical PAdES output, but the PDF is transmitted to Sigill).
            Default False: the hash-only privacy guarantee is absolute and such
            PDFs raise :class:`PdfUnsupported` instead — leave it off under a
            strict data-residency policy.
        :param signer_name: written into the PDF signature dictionary's /Name
            field — the signer name Acrobat shows before validation runs
            (without it, unvalidated signatures show as "Signed by Unknown").
            Set it to the seal certificate's subject CN; the cert lives
            server-side in the delegated flow.
        :param reason: written into the PDF signature dictionary's /Reason field.
        :param location: written into the PDF signature dictionary's /Location field.
        :param tags: evidence tags attached at creation (≤10 per evidence, ≤40 chars).
        :raises PdfUnsupported: when the local parser cannot handle this PDF's
            structure and ``allow_upload_fallback`` is False — nothing has been
            transmitted.
        :raises httpx.HTTPStatusError: for 4xx/5xx API errors.
        """
        # 1. Assemble the signature revision locally: placeholder /Contents slot,
        # ByteRange, and the digests over the signed ranges. Only these digests
        # are ever transmitted.
        try:
            prep = _pdf.prepare(pdf, datetime.now(timezone.utc), signer_name, reason, location)
        except ValueError as e:
            if not allow_upload_fallback:
                raise PdfUnsupported(str(e)) from e
            # Explicit opt-in: server-side sealing with the full parser. This is
            # the one code path in the SDK that transmits the PDF itself.
            return self._seal_pades_by_upload(
                pdf, certificate_id, label=label, qualified=qualified,
                reason=reason, location=location, tags=tags,
                reminders=reminders, reminder_days=reminder_days)

        return self._seal_prepared_core(
            prep, certificate_id, label=label, qualified=qualified, ltv=ltv,
            reminders=reminders, reminder_days=reminder_days, tags=tags)

    # ------------------------------------------------- two-phase PAdES flow

    def prepare_pades(
        self,
        pdf: bytes,
        *,
        signer_name: str | None = None,
        reason: str | None = None,
        location: str | None = None,
    ) -> PreparedPadesPdf:
        """Phase 1 of the two-phase delegated PAdES flow: assemble the
        placeholder signature revision locally and return it as a persistable
        checkpoint. Persist ``prepared_pdf``, then call seal_prepared_pades() —
        a pipeline that crashes after the server signed can finish later from
        the checkpoint plus the escrowed CMS (get_seal_cms() +
        complete_pades()).

        :raises PdfUnsupported: when the local parser cannot handle this PDF's
            structure; the two-phase flow has no upload fallback — use
            seal_pades(allow_upload_fallback=True) for that.
        """
        try:
            prep = _pdf.prepare(pdf, datetime.now(timezone.utc), signer_name, reason, location)
        except ValueError as e:
            raise PdfUnsupported(str(e)) from e
        return PreparedPadesPdf(prepared_pdf=prep.bytes, hash_hex=prep.document_hash.hex())

    def seal_prepared_pades(
        self,
        prepared_pdf: bytes,
        certificate_id: str,
        *,
        label: str | None = None,
        qualified: bool = False,
        ltv: bool = True,
        reminders: str | None = None,
        reminder_days: int | None = None,
        tags: list[str] | None = None,
    ) -> PadesSealResult:
        """Phase 2 of the two-phase delegated PAdES flow: sign a prepared
        revision (from prepare_pades(), possibly persisted and reloaded) and
        finish the seal locally. Everything is re-derived from the prepared
        bytes; equivalent to seal_pades() minus the local preparation and the
        upload fallback.

        :raises ValueError: when ``prepared_pdf`` is not a finalized prepared
            revision from prepare_pades().
        """
        prep = _pdf.recover(prepared_pdf)
        return self._seal_prepared_core(
            prep, certificate_id, label=label, qualified=qualified, ltv=ltv,
            reminders=reminders, reminder_days=reminder_days, tags=tags)

    @staticmethod
    def complete_pades(prepared_pdf: bytes, cms: bytes) -> bytes:
        """Finish a delegated PAdES seal offline: embed a CMS — typically
        re-fetched from escrow via get_seal_cms() — into a prepared revision
        persisted by prepare_pades(). No network access; the result is the
        sealed PDF at the level the CMS carries (B-T when timestamped, else
        B-BES). LTV upgrades are not re-applied on this path — re-seal via the
        normal flow when B-LT/B-LTA is required."""
        return _pdf.embed(_pdf.recover(prepared_pdf), cms)

    def _seal_prepared_core(
        self,
        prep: "_pdf.PreparedPdf",
        certificate_id: str,
        *,
        label: str | None,
        qualified: bool,
        ltv: bool,
        reminders: str | None,
        reminder_days: int | None,
        tags: list[str] | None,
    ) -> PadesSealResult:
        """Shared signing core for seal_pades() and seal_prepared_pades():
        digest → sign-pades-hash → embed → optional DSS + DocTimeStamp."""
        # 2. hash → Sigill → CMS (+ LTV material for the DSS).
        body: dict = {
            "hashHex": prep.document_hash.hex(),
            "certificateId": str(certificate_id),
            "qualified": qualified,
        }
        if label is not None:
            body["label"] = label
        # Expiry-reminder policy for the created evidence: "inherit" (default),
        # "on" (optionally with reminder_days 30/60/90/180), or "off" (muted).
        if reminders is not None:
            body["reminders"] = reminders
        if reminder_days is not None:
            body["reminderDays"] = reminder_days
        if tags:
            body["tags"] = list(tags)
        resp = self._http.post("/seal/sign-pades-hash", json=body)
        resp.raise_for_status()
        data = resp.json()

        cms = base64.b64decode(data["cmsBase64"])
        operation_id = data["operationId"]
        timestamped_by = data.get("timestampedBy")
        qualified_out = bool(data.get("qualified", False))
        cert_ders = [base64.b64decode(x) for x in (data.get("certChainDers") or [])]
        ocsp_ders = [base64.b64decode(x) for x in (data.get("ocspDers") or [])]

        # 3. Embed the CMS into the reserved slot.
        signed_pdf = _pdf.embed(prep, cms)

        # 4. Optional LTV: DSS (B-LT) + DocTimeStamp (B-LTA), both assembled
        # locally. Mirrors the server-side /seal/sign pipeline: the DocTimeStamp
        # is best-effort — a timestamp failure leaves a valid B-LT PDF.
        has_dss = has_doc_ts = False
        if ltv and (cert_ders or ocsp_ders):
            signed_pdf = _pdf.append_dss(signed_pdf, cert_ders, ocsp_ders, cms)
            has_dss = True

            try:
                dt_prep = _pdf.prepare_doc_timestamp(signed_pdf)
                stamp_body: dict = {
                    "tsaSlug": "auto",
                    "hashHex": dt_prep.document_hash.hex(),
                    "qualified": qualified,
                    # Ties the archival DocTimeStamp to its seal operation so the
                    # platform's evidence view can track — and archival-restamp —
                    # the token that governs the B-LTA horizon. Older platforms
                    # without the field simply ignore it.
                    "sealOperationId": str(operation_id),
                }
                if label is not None:
                    stamp_body["label"] = label
                if reminders is not None:
                    stamp_body["reminders"] = reminders
                if reminder_days is not None:
                    stamp_body["reminderDays"] = reminder_days
                dt_resp = self._http.post("/tsa/stamp-hash", json=stamp_body)
                dt_resp.raise_for_status()
                token = base64.b64decode(dt_resp.json()["tokenBase64"])

                signed_pdf = _pdf.embed_doc_timestamp(dt_prep, token)
                has_doc_ts = True
            except Exception:
                # B-LT is still a valid, LTV-enabled seal; the archival timestamp
                # can be added later by re-sealing or via the server-side path.
                pass

        # Same format ladder as the server-side /seal/sign PDF branch.
        if timestamped_by is None:
            fmt = "pades-bes"
        elif not has_dss:
            fmt = "pades-b-t"
        elif not has_doc_ts:
            fmt = "pades-b-lt"
        else:
            fmt = "pades-b-lta"

        return PadesSealResult(
            sealed_pdf=signed_pdf,
            operation_id=operation_id,
            format=fmt,
            timestamped_by=timestamped_by,
            qualified=qualified_out,
        )

    def _seal_pades_by_upload(
        self,
        pdf: bytes,
        certificate_id: str,
        *,
        label: str | None,
        qualified: bool,
        reason: str | None,
        location: str | None,
        tags: list[str] | None = None,
        reminders: str | None = None,
        reminder_days: int | None = None,
    ) -> PadesSealResult:
        """Upload fallback (opt-in via ``allow_upload_fallback``): server-side
        PAdES sealing through POST /seal/sign. Same output levels as the
        delegated path; the server handles DSS + DocTimeStamp."""
        data: dict = {"certificateId": str(certificate_id), "qualified": "true" if qualified else "false"}
        if label is not None:
            data["label"] = label
        if reason is not None:
            data["reason"] = reason
        if location is not None:
            data["location"] = location
        if reminders is not None:
            data["reminders"] = reminders
        if reminder_days is not None:
            data["reminderDays"] = str(reminder_days)
        if tags:
            # httpx encodes a list value as repeated form fields — the shape
            # the server's repeated-key form reader expects.
            data["tags"] = list(tags)
        resp = self._http.post(
            "/seal/sign",
            data=data,
            files={"file": (label or "document.pdf", pdf, "application/pdf")},
        )
        resp.raise_for_status()

        tsa = resp.headers.get("X-Seal-Timestamped-By")
        return PadesSealResult(
            sealed_pdf=resp.content,
            operation_id=resp.headers.get("X-Seal-Operation-Id", ""),
            format=resp.headers.get("X-Seal-Format", "pades-bes"),
            timestamped_by=None if tsa in (None, "none") else tsa,
            qualified=resp.headers.get("X-Seal-Qualified", "").lower() == "true",
        )

    # -------------------------------------------------------------- evidence

    def get_seal_cms(self, operation_id: str) -> bytes | None:
        """Download the escrowed signature object for a seal operation
        (GET /seal/operations/{id}/p7s). For PAdES operations this is the
        /Contents CMS — the input to complete_pades(); for CAdES/JAdES it is
        the detached .p7s / JWS. Returns None when nothing is stored for the
        operation (the tenant setting was off, or the id is unknown)."""
        resp = self._http.get(f"/seal/operations/{operation_id}/p7s")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.content

    def get_evidence_record(
        self,
        data: bytes | None = None,
        *,
        hash_hex: str | None = None,
    ) -> EvidenceRecord | None:
        """Fetch the newest evidence record for an artifact, as recorded for
        the authenticated tenant (GET /api/transactions/by-hash/{hash}).
        Returns None when the tenant holds no record. The CI-gate primitive:
        check existence and how close ``cert_not_after`` (the renewal horizon)
        is.

        Pass either the artifact ``data`` (hashed locally, SHA-256) or an
        explicit ``hash_hex``."""
        if (data is None) == (hash_hex is None):
            raise ValueError("Pass exactly one of data or hash_hex")
        h = hash_hex.lower() if hash_hex else hash_bytes(data, alg="SHA-256")
        resp = self._http.get(f"/api/transactions/by-hash/{h}")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        b = resp.json()
        return EvidenceRecord(
            transaction_id=b["id"],
            hash=b["hash"],
            hash_algorithm=b.get("alg"),
            gen_time=b.get("genTime"),
            created_at=b["createdAt"],
            tsa_name=b.get("tsaName"),
            label=b.get("label"),
            cert_not_before=b.get("certNotBefore"),
            cert_not_after=b.get("certNotAfter"),
            is_restamp=bool(b.get("isRestamp", False)),
            has_tsr=bool(b.get("hasTsr", False)),
        )

    def lookup(
        self,
        data: bytes | None = None,
        *,
        hash_hex: str | None = None,
    ) -> PublicLookupResult | None:
        """Public existence check (GET /api/lookup/{hash}, no auth required):
        has this artifact been timestamped, by anyone who chose to disclose
        it? Discoverability is opt-in per tenant/evidence, so None means "no
        publicly disclosed record" — deliberately indistinguishable from
        "never stamped". Third-party verification of published artifacts
        (releases, git objects)."""
        if (data is None) == (hash_hex is None):
            raise ValueError("Pass exactly one of data or hash_hex")
        h = hash_hex.lower() if hash_hex else hash_bytes(data, alg="SHA-256")
        resp = self._http.get(f"/api/lookup/{h}")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        b = resp.json()
        records = list(b.get("records") or [])
        return PublicLookupResult(
            count=int(b.get("count", len(records))),
            latest=b.get("latest") or (records[0] if records else {}),
            records=records,
        )

    def export_audit_package(self, transaction_id: str) -> bytes:
        """Download the evidence's audit package
        (GET /api/transactions/{id}/audit-package.zip): every token of the
        restamp chain, embedded certificates, the latest verification report,
        the custody log, the stored detached signature when present, and a
        SHA-256 manifest — independently verifiable offline with standard
        tools."""
        resp = self._http.get(f"/api/transactions/{transaction_id}/audit-package.zip")
        resp.raise_for_status()
        return resp.content

    # ---------------------------------------------------------- verify_cades

    def verify_cades(
        self,
        data: bytes,
        p7s: bytes,
        *,
        tsr: bytes | None = None,
    ) -> CadesVerifyResult:
        """Verify a detached CAdES signature via POST /seal/verify.

        Sends the original document and .p7s to the Sigill API for server-side
        verification. The endpoint is public — no API key is required — but the
        existing HTTP client (with auth header) works fine against it.

        :param data: the original document bytes that were sealed.
        :param p7s: the detached CAdES signature bytes (.p7s).
        :param tsr: optional standalone RFC 3161 timestamp response bytes (.tsr).
        :raises httpx.HTTPStatusError: for 4xx/5xx API errors.
        """
        import base64
        body_json: dict = {
            "hashHex":   hash_bytes(data, alg="SHA-256"),
            # Always supply SHA-512 so a hybrid seal's ML-DSA content binding is
            # actually checked (content_bound 'yes'/'no' rather than 'not_checked').
            # Ignored by the server for classical-only seals.
            "hashHex512": hash_bytes(data, alg="SHA-512"),
            "p7sBase64": base64.b64encode(p7s).decode(),
        }
        if tsr is not None:
            body_json["tsrBase64"] = base64.b64encode(tsr).decode()
        resp = self._http.post("/seal/verify-hash", json=body_json)
        resp.raise_for_status()
        return CadesVerifyResult(**_map_detached_verify(resp.json().get("cades", {})))

    # ---------------------------------------------------------------- verify

    def verify(
        self,
        envelope: SealedAiEvidenceEnvelope,
        external_payloads: Mapping[str, bytes] | None = None,
    ) -> AiEvidenceVerificationResult:
        """Verify a sealed envelope. Collects all issues — does not short-circuit.

        Returns an AiEvidenceVerificationResult. ``result.is_valid`` is True iff the
        envelope hash recomputes correctly, every supplied/required external payload
        matches its registered hash, and at least one proof parses with a matching
        message imprint.
        """
        external_payloads = external_payloads or {}
        result = AiEvidenceVerificationResult(is_valid=True)

        # 1. Recompute envelope hash and compare to integrity.envelopeHash.
        registered = (
            envelope.get("integrity", {}).get("envelopeHash") if isinstance(envelope, dict) else None
        )
        try:
            computed_hex, _ = compute_envelope_hash(envelope, alg=(registered or {}).get("alg", "SHA-256"))
            result.envelope_hash_hex = computed_hex
        except Exception as e:
            result.add_issue(
                VerificationIssue(
                    kind=VerificationIssueKind.CANONICALIZATION_FAILED,
                    target="envelope",
                    message=f"Cannot canonicalize envelope: {e}",
                )
            )
            return result  # nothing else makes sense without a hash

        if not registered or "hex" not in registered:
            result.add_issue(
                VerificationIssue(
                    kind=VerificationIssueKind.HASH_MISMATCH,
                    target="envelope",
                    message="Envelope has no integrity.envelopeHash",
                )
            )
        elif registered["hex"] != computed_hex:
            result.add_issue(
                VerificationIssue(
                    kind=VerificationIssueKind.HASH_MISMATCH,
                    target="envelope",
                    message="envelope_hash_does_not_match: envelope content has been modified",
                    expected=registered["hex"],
                    actual=computed_hex,
                )
            )

        # 2. Walk payload refs and check each against external_payloads.
        for path, ref_node in self._iter_payload_refs(envelope):
            if "hash" not in ref_node:  # inline-only refs are checked by the canonical hash
                continue
            ref_id = ref_node.get("ref")
            if not ref_id:
                # malformed envelope — should not happen if produced by this SDK
                result.add_issue(
                    VerificationIssue(
                        kind=VerificationIssueKind.HASH_MISMATCH,
                        target=path,
                        message="payloadRef has 'hash' but no 'ref'; cannot resolve external bytes",
                    )
                )
                continue
            if ref_id not in external_payloads:
                result.add_issue(
                    VerificationIssue(
                        kind=VerificationIssueKind.HASH_MISMATCH,
                        target=ref_id,
                        message=f"payload_not_supplied: external bytes for ref {ref_id!r} were not provided to verify()",
                        expected=ref_node["hash"]["hex"],
                    )
                )
                continue
            actual_hex = hash_bytes(
                external_payloads[ref_id], alg=ref_node["hash"].get("alg", "SHA-256")
            )
            if actual_hex != ref_node["hash"]["hex"]:
                result.add_issue(
                    VerificationIssue(
                        kind=VerificationIssueKind.HASH_MISMATCH,
                        target=ref_id,
                        message=f"digest_does_not_match: supplied bytes for ref {ref_id!r} hash to a different value",
                        expected=ref_node["hash"]["hex"],
                        actual=actual_hex,
                    )
                )

        # 3. Walk proofs and verify each. Re-canonicalize so we can recompute the message
        # imprint with whatever hash algorithm the TSA used (Sigill auto-mode hashes the
        # request with SHA-512 even when the envelope hash itself is SHA-256).
        _, canonical_bytes = compute_envelope_hash(envelope, alg=(registered or {}).get("alg", "SHA-256"))
        proofs = envelope.get("proofs", []) if isinstance(envelope, dict) else []
        if not proofs:
            result.add_issue(
                VerificationIssue(
                    kind=VerificationIssueKind.TIMESTAMP_UNAVAILABLE,
                    target="proofs",
                    message="Envelope has no proofs[]; was sealed without a timestamp.",
                )
            )
        for i, proof in enumerate(proofs):
            self._verify_proof(proof, result, i, canonical_bytes)

        return result

    # ------------------------------------------------------------ internals

    def _populate_payload_hashes(
        self, env: dict, external_payloads: Mapping[str, bytes]
    ) -> None:
        """Fill in payloadRef.hash for any ref whose bytes the caller supplied.

        If hash is already present and the bytes are also supplied, verify they match
        and raise HashMismatch on disagreement (producer-time strictness). If hash is
        absent but bytes are also not supplied, leave the ref alone — verification
        will catch this case.
        """
        for path, ref_node in self._iter_payload_refs(env):
            if "inline" in ref_node:
                continue
            ref_id = ref_node.get("ref")
            if not ref_id or ref_id not in external_payloads:
                continue
            data = external_payloads[ref_id]
            alg = ref_node.get("hash", {}).get("alg", "SHA-256")
            actual = hash_bytes(data, alg=alg)
            if "hash" in ref_node and ref_node["hash"].get("hex") not in (None, "", actual):
                raise HashMismatch(
                    f"Pre-declared hash for ref {ref_id!r} ({ref_node['hash']['hex']}) "
                    f"does not match supplied bytes ({actual})"
                )
            ref_node["hash"] = {"alg": alg, "hex": actual, "sizeBytes": len(data)}

    @staticmethod
    def _iter_payload_refs(env):
        """Yield (path, node) for every dict that looks like a payloadRef."""
        # A payloadRef has either inline or hash, plus optional ref/contentType/encoding.
        # We identify them by the presence of one of inline/hash/ref while also being a dict.
        def looks_like_ref(d: dict) -> bool:
            if not isinstance(d, dict):
                return False
            return any(k in d for k in ("inline", "hash", "ref")) and any(
                k in d for k in ("contentType", "encoding", "ref", "hash", "inline")
            )

        # Top-level slots known to hold payloadRefs:
        for key in ("prompt", "output"):
            node = env.get(key)
            if looks_like_ref(node):
                yield key, node
        for arr_key in ("inputs", "retrievedContext", "outputArtifacts"):
            for i, item in enumerate(env.get(arr_key, []) or []):
                if looks_like_ref(item):
                    yield f"{arr_key}[{i}]", item

    def _verify_proof(self, proof, result, index, canonical_bytes: bytes):
        """Verify a single proof entry against the envelope's canonical bytes.

        For RFC 3161 proofs: parse the TSR, then check that the TSA's message-imprint
        equals SHA-x(canonical_bytes) where SHA-x is whichever algorithm the TSR used.
        """
        target = f"proofs[{index}]"
        if not isinstance(proof, dict):
            result.add_issue(
                VerificationIssue(
                    kind=VerificationIssueKind.INVALID_PROOF,
                    target=target,
                    message="proof is not an object",
                )
            )
            return
        if proof.get("type") != "rfc3161":
            result.add_issue(
                VerificationIssue(
                    kind=VerificationIssueKind.INVALID_PROOF,
                    target=target,
                    message=f"unsupported proof type {proof.get('type')!r}; v1 supports 'rfc3161'",
                )
            )
            return
        try:
            parsed = parse_tsr(proof["tsrBase64"])
        except InvalidProof as e:
            result.add_issue(
                VerificationIssue(
                    kind=VerificationIssueKind.INVALID_PROOF,
                    target=target,
                    message=str(e),
                )
            )
            return

        # The TSA's message-imprint is over the bytes we submitted to /tsa/stamp, which
        # were the canonical envelope bytes. Recompute and compare.
        if parsed.hash_alg in ("SHA-256", "SHA-384", "SHA-512"):
            expected_imprint = hash_bytes(canonical_bytes, alg=parsed.hash_alg)
            if parsed.hashed_message_hex != expected_imprint:
                result.add_issue(
                    VerificationIssue(
                        kind=VerificationIssueKind.INVALID_PROOF,
                        target=target,
                        message="TSR message-imprint does not match envelope canonical bytes",
                        expected=expected_imprint,
                        actual=parsed.hashed_message_hex,
                    )
                )
        else:
            result.add_issue(
                VerificationIssue(
                    kind=VerificationIssueKind.INVALID_PROOF,
                    target=target,
                    message=f"TSR uses unsupported hash algorithm {parsed.hash_alg!r} (OID {parsed.hash_alg_oid})",
                )
            )

        result.timestamps.append(
            {
                "tsa_name": parsed.tsa_name,
                "gen_time": parsed.gen_time.isoformat(),
                "serial": parsed.serial,
                "hash_alg": parsed.hash_alg,
                "hashed_message_hex": parsed.hashed_message_hex,
                "qualified": bool(proof.get("qualified", False)),
                "policy_oid": parsed.policy_oid,
            }
        )

    def _stamp(self, hash_hex: str, *, tsa_slug: str, qualified: bool, label: str | None,
               tags: list[str] | None = None):
        """Call Sigill /tsa/stamp-hash with the SHA-256 hex digest of the canonical envelope.

        Only the digest is transmitted — the envelope never leaves the machine.
        Returns a proof dict shaped per spec §5. Raises TimestampUnavailable if
        Sigill reports all TSAs failed.
        """
        body: dict = {
            "tsaSlug": tsa_slug,
            "hashHex": hash_hex,
            "qualified": qualified,
        }
        if label is not None:
            body["label"] = label
        if tags:
            body["tags"] = list(tags)
        resp = self._http.post("/tsa/stamp-hash", json=body)
        if resp.status_code == 502:
            try:
                payload = resp.json()
            except Exception:
                payload = {}
            raise TimestampUnavailable(
                payload.get("message", "All enabled TSAs failed."),
                failures=payload.get("failures", []),
                attempts=payload.get("attemptsTried", 0),
            )
        resp.raise_for_status()
        data = resp.json()
        proof = {
            "type": "rfc3161",
            "tsrBase64": data["tsrBase64"],
            "tsaName": data.get("tsaName"),
            "genTime": data.get("genTime"),
            "serial": data.get("serial"),
            "qualified": bool(data.get("qualified", False)),
        }
        if data.get("policyOid"):
            proof["policyOid"] = data["policyOid"]
        return proof

    # context manager so callers can `with SigillClient(...) as c:`
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def close(self) -> None:
        if self._owns_http:
            self._http.close()
