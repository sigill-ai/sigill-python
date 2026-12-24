# Agent Evidence Profiles v1 — Common Rules

**Status:** v1.0, normative.

Three sibling profiles of [`AiEvidenceEnvelopeV2`](./ai-evidence-envelope-v2.md)
together describe one controlled agent run:

| Phase | Profile | Content type (`sigD.ctys[0]`) | Count per run |
|---|---|---|---|
| Before | [Agent Control Artifact](./agent-control-artifact-v1.md) | `application/vnd.sigill.agent-control+json` | one |
| During | [Agent Execution Evidence](./agent-execution-evidence-v1.md) | `application/vnd.sigill.agent-execution+json` | one per event |
| After | [Control Evaluation](./control-evaluation-v1.md) | `application/vnd.sigill.control-evaluation+json` | zero or more |

They are sibling profiles in the sense of v2 §2: each is its own content type
with its own schema, sealed through the identical blind mechanism
(`POST /seal/sign-hashes`), never an `extensions` block. v2 §4
(canonicalization), §5 (JAdES binding, including the v2.1 reference form of
§5.2 and §5.4), §6 (artifact container) and §8 (what Sigill receives) apply
unchanged. This document holds what the three share.

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Family core and conformance

Every profile envelope carries the v2 family core:

| Field | Rule |
|---|---|
| `schemaName` | Profile constant: `AgentControlArtifact`, `AgentExecutionEvidence` or `ControlEvaluation`. |
| `schemaVersion` | `"1"`. |
| `evidenceId` | A bare UUID, as the v2 family core requires. Verifiers SHOULD also accept the `urn:uuid:<uuid>` form and compare identifiers after removing that prefix and lower-casing. |
| `createdAt` | RFC 3339 UTC with `Z`. The producer's clock. |
| `actor` | `{ type, id, version? }`. `type` is `user`, `service`, `system` or `agent` for the first two profiles and `verifier` for Control Evaluation. |
| `activity` | `{ name, correlationId }`, **both required**. `correlationId` is the run identifier; every artifact of one run carries the same, non-empty value. |
| `objects[]` | Detached objects, index-aligned with `sigD.pars[1…]` as v2 §3.1 and §5.2 prescribe. Each profile defines its own closed set of `role` values. |
| `extensions` | Optional, producer-private, as v2 §2. Never carries profile semantics. |

**Conformance.** Every envelope MUST validate against its profile's complete
schema — optional fields are optional to supply, never exempt from validation
when present — and MUST be valid I-JSON: no repeated member names anywhere, no integers
beyond ±2^53, no lone surrogates, no NaN or Infinity. The decoded protected
header of its signature is held to the same rules and MUST be strict UTF-8;
a header that is not cannot name a signer (§3). The header's `sigD` lists
the envelope first and then `objects[]` in order: `pars`, `hashV` and `ctys`
each have one entry per signed object, and `ctys[i+1]` equals
`objects[i].contentType` (`""` when absent). Schemas are
`additionalProperties: false` throughout; the only open fields are
`extensions` and per-object `metadata`.

**Integers.** `chain.seq` and `step.finalSeq` are whole numbers from 0 to 2147483647. A
JSON number whose value is whole denotes that integer whatever its written form (`1`,
`1.0`, `1e0`), as JSON Schema's `integer` type defines; it is compared and fingerprinted as
that integer. A boolean, a fraction, a negative number or a value above 2147483647 is a
schema violation: it fails `envelope`, and the event has no valid `seq` (reported under
`sequence`), never silently treated as absent. The upper bound is a clarification, not a
new restriction: it is the range every implementation can read, and a complete bundle never
goes beyond `seq` 1999 (§7).

## 2. The binding rule (normative)

All references between artifacts use one mechanism:

> **signatureSha256(A)** = lowercase hex SHA-256 over the base64url-decoded
> JWS Signature Value of the classical signature entry of artifact A.

- Every artifact's JWS MUST carry **exactly one classical signature entry** —
  one `signatures[]` element whose readable protected header has an `alg`
  not starting with `ML-DSA`, or a flattened JWS — plus at most the hybrid
  ML-DSA entry, which never participates in binding. An entry whose
  protected header cannot be read counts as classical. So the signature a
  reference commits to and the signature that is verified are the same one.
- The signature value MUST be strict base64url (alphabet `A–Z a–z 0–9 - _`,
  no padding); otherwise the artifact has no `signatureSha256`.
- Unprotected headers (timestamps, revocation values) are excluded, so later
  augmentation never breaks a reference.

| Reference | Field | Points to |
|---|---|---|
| Chain link | `chain.prevSignatureSha256` | the previous Execution Evidence artifact |
| Run to controls | `binds.controlArtifactSignatureSha256` | the run's Control Artifact |
| Evaluation to run | `subject.runEndSignatureSha256`, `subject.controlArtifactSignatureSha256` | the `run_end` artifact and the Control Artifact |

Because a reference derives from a signature, it can only be produced after
the target was sealed — which is what makes "sealed before the first event"
provable.

## 3. One signer per run (normative)

The chain protects the order of a run against its producer, but not against
anyone else who can produce a valid signature (another tenant, a rotated key,
a self-signed key): truncating a run and appending forged events whose links
compute from the public signatures is otherwise undetectable.

- The **signer** of an artifact is the `x5t#S256` value in the protected
  header of its classical signature entry. That header MUST also carry `x5c`,
  and `x5t#S256` MUST equal the base64url SHA-256 of the DER certificate
  `x5c[0]`.
- The Control Artifact and every Execution Evidence artifact of a run MUST
  have the same signer. A Control Evaluation is signed by its verifier and
  MAY — SHOULD, in production — have a different signer of its own.
- A verifier MAY be given the signer(s) it expects, separately for the run
  and for evaluations, and then fails anything signed by others.
- **Consistency is not identity.** One signer proves one key signed the whole
  run, not *whose* key it is. Verifiers report the signing certificate's chain
  trust as the signature service established it (`trusted_chain` or
  `platform` when it chains to a trusted root) and warn whenever it is
  anything else and no expected signers were given.
- A signature verifier plugged into a run verifier MUST verify each signature
  against `x5c[0]` of the same protected header that names the signer — never
  against a key looked up by `kid`, tenant or registry. `POST
  /seal/verify-objects` does.

### 3.1 One organisation per run, under a shared certificate (normative)

A service may seal for many organisations with one certificate of its own. There §3 proves only
that the run went through that service: another customer could append events, and the signer would
still be the same.

- Such a service SHOULD sign an **organisation mark** into the protected header of every artifact:
  one entry of `srAts.claimed` (ETSI TS 119 182-1) with `mediaType`
  `application/vnd.sigill.organisation-mark`, `encoding` `8bit`, and `qVals` holding one non-empty
  string. The same organisation always gets the same mark under that certificate. The service, never
  the caller, sets it. It MUST NOT let a reader identify the organisation, or compute the mark from
  a guess of who it is.
- A header with no such entry, with more than one, or with a malformed one carries no mark.
- The run's mark is the reference event's (`run_start`, else the first event), else the first mark
  found, else the Control Artifact's. Any other mark in the Control Artifact or an event fails
  `signatures`.
- An artifact without a mark does not fail the run: seals made before the service began to mark
  them stay valid. A verifier MUST warn that the organisation is not established when the
  certificate is known to be shared — a mark is present, or the signature service says so — and any
  artifact of the run has no mark. This holds for a pinned certificate too.
- An expected signer (§3) is the thumbprint alone, or `<x5t#S256>.<mark>` for one organisation
  under a shared certificate. Pinned with a mark, every artifact MUST carry that mark.
- A verifier reports the run's mark only when every artifact carries it. Wherever else a signer is
  expected (a run tree's root, an agent's affiliation), a mark matches only such a run.
- A mark shows that one organisation made the run. It does not say which.

## 4. Timestamp policy (normative)

Signing every event is cheap; timestamping every event is not, in money or in
latency. The default is therefore: **seal every event, timestamp to wrap up.**

The policy is signed in the Control Artifact (`timestampPolicy`), so it is
locked before the run starts:

```json
"timestampPolicy": {
  "profile": "throughput",
  "everyEvents": 0,
  "everySeconds": 0,
  "consequential": false
}
```

| Field | Default | Meaning |
|---|---|---|
| `profile` | `throughput` | `throughput`: events are sealed B-B (signature only, no timestamp, no OCSP) unless a rule below requires a timestamp. `per-event`: every event is timestamped. |
| `everyEvents` | `0` (off) | Require a timestamp on the N-th event since the last one. |
| `everySeconds` | `0` (off) | Require a timestamp on the first event `everySeconds` or more after the last required one. |
| `consequential` | `false` | Require a timestamp on every event with `step.consequential: true`. |

Always timestamped, whatever the policy: the **Control Artifact**, **`run_end`**
and every **Control Evaluation**. An event MAY declare `step.timestamp:
"required"` to be timestamped anyway (a producer may require more, never
less).

A verifier recomputes, from the signed policy alone, which events had to carry
a timestamp:

```
sinceStamp := 0; lastStampTime := null
for each event in seq order:
  required := profile = "per-event"
           or type = "run_end"
           or (policy.consequential and step.consequential)
           or (everyEvents > 0 and sinceStamp + 1 ≥ everyEvents)
           or (everySeconds > 0 and seq > 0 and lastStampTime ≠ null and eventTime ≠ null
               and eventTime − lastStampTime ≥ everySeconds)
           or step.timestamp = "required"
  if required: sinceStamp := 0; lastStampTime := eventTime
  else:        sinceStamp := sinceStamp + 1
  if seq = 0 and lastStampTime = null: lastStampTime := eventTime
```

`step.eventTime` carries millisecond precision, and a producer MUST decide on
exactly that truncated value, so producer and verifier always agree.

Without the Control Artifact (`run_only`) the policy is unknown: the verifier
requires only `run_end` and declared events and reports `timestamps: warn`
(the run is invalid anyway, §8: `control`). A Control Artifact without
`timestampPolicy` is judged under the defaults above, with a warning.

**What this proves.** The order of events is proven by the chain. An
unstamped event's time is bounded above by the next timestamped artifact's
`sigTst` (the chain makes every earlier signature exist before it) and below
only by the order of the chain: it was sealed after the Control Artifact's
signature existed, because it commits to it. A timestamp is an upper bound on
when a signature existed, never a lower one, and it sits in the unprotected
header, so it can be added later. The exact time is the producer's claim.
Anyone who can seal with the run's certificate — Sigill's key store, used
through the tenant's API credentials — could in principle rewrite the
unstamped events of a run until `run_end` is timestamped. Timestamping
consequential events narrows that window at the cost of one timestamp each.

## 5. Detached objects

Everything under `objects[]` stays with the producer (v2 §3.1). A `uri` a
producer emits MUST match the v2 §3.1 production reference profile and SHOULD
be `objects/<uuid>` (lower-case UUID); it is opaque and never dereferenced; it
MUST NOT carry personal data. Verifiers do not apply the production profile to
historical evidence: artifacts sealed before v2.1 carry `urn:uuid:<uuid>`
object URIs and remain valid. `contentType` SHOULD be set. The same object MAY
appear in several artifacts (the control set appears in both the Control
Artifact and the Control Evaluation); when it does, the URI and the digest
MUST be identical in each. An object first sealed under a legacy URI keeps
it; re-referencing it in a new seal is a transition allowance that ends when
the signing service enforces the production profile (v2 §3.1, §10.1) — after
that the producer starts a fresh run. A run MAY mix reference forms across artifacts
(a run that straddles a producer upgrade); each artifact's envelope reference
is classified from its own signature (v2 §5.2 rule 2).

Correlation and evidence identifiers are not object references and keep
their `urn:uuid:` forms (§1, §7).

## 6. Producer rules

1. The Control Artifact is sealed before `run_start`; each event is sealed
   before the next is built (`prevSignatureSha256` needs the previous
   signature).
2. An artifact whose timestamp is required MUST be sealed with one. If the
   sealing service returns none, the producer MUST treat the run as failed.
3. After any sealing failure the producer MUST NOT continue the chain; the
   run then verifies as `run_open` or `run_invalid`, never as finalized. A
   request repeated under §6.2 is not a failure until its repeats give up: the
   seal it returns is the seal of the artifact, and the chain goes on with it.
4. A producer SHOULD validate every envelope against §1–§4 before sealing it,
   so it never seals an artifact its own verifier would reject. Producer
   extension data never uses the profile's own member names.
5. Payload bytes stay with the producer. Only digests, opaque URIs and object
   content types reach the sealing service (v2 §8); producers SHOULD NOT send
   operation labels derived from event types.

### 6.1 Delivery to an index (informative)

A producer MAY also deliver a run's artifacts to an evidence index — for example its
organisation's Sigill — so that the run can be shown there while it runs and after it
ends. Delivery is optional and opt-in; a run that is never delivered is complete evidence
on its own.

- Each artifact is delivered in the form of §7: its signed envelope, its signature and its
  `objectDigests`. Payload bytes are never delivered, except that a policy document the
  producer chooses to disclose travels with the Control Artifact.
- A producer delivers in chain order: the Control Artifact, then the events by `seq`. An
  index can still receive artifacts out of order or with gaps (a retry, a later catch-up);
  a gap is a verification finding (§8) until it is filled.
- Delivering an artifact the index already holds changes nothing, so a producer may
  retry, and may deliver a stored bundle later.
- A delivery failure is not a sealing failure: it is not a failure under §6 rule 3, the
  chain goes on, and the sealed artifacts remain the evidence.

### 6.2 Repeating a seal request

A producer that gets no answer, a timeout, HTTP 408, 429 or 5xx, or a 409
`idempotency_in_progress` cannot tell whether its artifact was sealed. A
producer that sends an `Idempotency-Key` header with the artifact's **first**
seal request MAY repeat the identical request with the same key; every artifact
has its own key (`sigill-agent:` + the envelope's SHA-256 hex is one such key).
The sealing service answers a repeat with the seal it recorded for that key, or
records one seal if none was recorded; it refuses the key for any other request
or caller (409 `idempotency_key_reused`). A repeat is still checked like a first
request, so it can be refused when the certificate or the caller's permission
changed meanwhile. Repeats are short and bounded (the SDKs make up to 5 attempts
with about 10 seconds of waiting between them); a key is remembered for 24
hours. A producer never continues the chain with a signature other than the one
the service returned for that artifact.

## 7. The bundle

The portable form of a controlled run:

```json
{
  "format": "AgentRunBundle",
  "bundleVersion": "1",
  "correlationId": "urn:uuid:…",
  "controlArtifact": { "envelope": {…}, "signature": {…}, "objectDigests": { "<uri>": "<sha256 hex>" } },
  "artifacts":       [ { "envelope": {…}, "signature": {…}, "objectDigests": {…} } ],
  "evaluations":     [ { "envelope": {…}, "signature": {…}, "objectDigests": {…} } ],
  "payloads": { "<uri>": "<base64>" }
}
```

- `artifacts[]` holds the Execution Evidence, at most 2000; `evaluations[]`
  at most 64; `payloads` at most 20000 entries; JSON nesting at most 64
  levels. These are properties of a bundle: producers stop a run at 1999
  events so `run_end` always fits. `controlArtifact`
  MAY be null; `evaluations` and `payloads` MAY be absent.
- `objectDigests` carries each object's SHA-256 as recorded by the producer;
  a blind verification needs only these. A supplied payload is hashed and
  used instead, which upgrades `objects` from "digests match" to "content
  matches". Every payload key MUST be the URI of a signed object of some
  artifact in the bundle.
- `correlationId` in the bundle is an index for humans; verifiers take the
  run identifier only from the signed envelopes.
- Parsing is strict: a malformed entry, a non-hex digest, invalid base64, a
  repeated member name or a non-JSON constant invalidates the whole bundle
  and lists every problem found.

## 8. Verification

A verifier takes a bundle and reports these checks, each `ok`, `warn` or `bad`.
Later checks run even when earlier ones fail, so the report is complete.

| Check | `bad` when |
|---|---|
| `correlation` | An event carries no signed, non-empty `correlationId`, or it differs from the run's. |
| `sequence` | A `seq` is missing, duplicated or absent; or the run does not have exactly one `run_start`, at `seq` 0. Missing positions are listed. |
| `chain` | Any `prevSignatureSha256` is not `signatureSha256` of the previous event, or `seq` 0 carries one. |
| `envelope` | An artifact fails its profile schema or §1 conformance, or its signed actor/version differs from `run_start`'s. |
| `signatures` | A signature fails; an artifact does not carry exactly one classical signature; an event's or the Control Artifact's signer differs from the run's or cannot be established; the run's signer is not among the expected signers; or a hybrid seal's ML-DSA commitment is anything but `absent` or `verified`. |
| `timestamps` | An artifact required by §4 lacks a valid timestamp, a present timestamp is invalid, or the signed policy is malformed. `warn` while no valid `run_end` anchor exists, or without the Control Artifact. |
| `objects` | A signed object was not supplied, no longer matches, a supplied payload contradicts its supplied digest, the signature and envelope disagree on the object list (`sigD.pars`, `hashV` and `ctys` must be index-aligned with `objects[]`, §1), one URI is signed with different content in two artifacts of the run (§5), or unsigned data was supplied. `warn` when every object matched by digest but some payloads were not supplied. |
| `finalization` | More than one `run_end`; `run_end` is not last; it has no valid `runDisposition`; its `finalSeq` is not its own `seq`, or its `finalPrevSignatureSha256` is not its own `chain.prevSignatureSha256`; or it lacks a valid timestamp. `warn` when there is no `run_end`. |
| `control` | The Control Artifact the run binds is not supplied (`run_only`): `run_start` must bind one, so a bundle without it is always incomplete, and omitting it would otherwise hide a broken control basis or a stricter policy; `run_start`'s `binds.controlArtifactSignatureSha256` is not `signatureSha256` of the supplied Control Artifact, or a later event binds another; the Control Artifact fails its own signature, objects or timestamp, its `correlationId` is not the run's, or its `agent` is not the run's actor. |

**Run verdict:** any `bad` → `run_invalid`; no `run_end` → `run_open`;
otherwise `run_finalized`. Malformed evidence is a verdict, never an error: a
verifier never raises on it.

**Binding state:** `bound` (run and its Control Artifact), `run_only`,
`control_only` (a Control Artifact without events), `unbound`.

**TSA trust** (a warning, never fatal): a timestamp proves time only if its
TSA is trusted. The signature service reports `trust` per timestamp
(`trusted_chain` or `qualified` are trusted; `untrusted`, `unknown`, or no
value are not); every timestamped artifact whose TSA is not trusted is listed
in one warning ("TSA trust not established"). Until a verifier sees a trusted
TSA, "unchanged since `run_end` was timestamped" holds only as far as that
TSA can be trusted.

**Seal time, as defence in depth** (reported as warnings, never fatal):

- `controlSealedBeforeRun`: the Control Artifact's `sigTst` genTime is not
  later than the run's first event timestamp (`run_start`'s when it has one,
  else the first timestamped event's, usually `run_end`) plus one second for
  TSA accuracy. `null` when either is missing.
- `eventTimesPlausible`: every event's `eventTime` lies within the window the
  timestamps allow — no earlier than the Control Artifact's genTime, and no
  later than the genTime of the first valid timestamp at or after its own
  `seq` (its own, or the next one: the chain makes it exist before that) —
  with six seconds of allowance on either side (five of clock skew, one of
  TSA accuracy). Unstamped events are checked too. `null` when no bound
  exists.
Seal times are never compared along the chain: `prevSignatureSha256` proves
that order already.

**Evaluations** are reported per evaluation, never merged into the run
verdict: `subjectBound` (its `subject` names this run's `run_end` and Control
Artifact), `controlSetDigestMatches`, `baselineDigestMatches` (when the
evaluation carries a `baseline-state`), its own signature — valid only when it
covers this very envelope — timestamp, signer and chain trust, and `overall` and `controls[]` **unchanged**. `valid` combines them: signature over this very
envelope, timestamp, intact objects, schema, subject, control set and baseline
(when carried); `overall` is meaningful only when `valid` is true. Only
digests the signatures confirmed count for `controlSetDigestMatches` and
`baselineDigestMatches`: a bundle's `objectDigests` are unsigned. An
evaluation that names this Control Artifact and a `run_end` the bundle does
not contain is reported as a warning (events may have been withheld). A
verifier never evaluates controls.

**Signature verification** of each artifact is the v2 object-level verdict
(v2 §7): the verifier supplies the JCS digest of its own copy of the envelope
under the envelope reference that artifact's signature carries
(`sigill-envelope.json`, or `urn:sigill:envelope` for seals made before v2.1;
v2 §5.2 rule 2) plus one digest per object, offline or through the blind
`POST /seal/verify-objects`; either way only digests leave the verifier. Any
other `pars[0]` fails `objects` (the signature and envelope disagree on the
object list). Either reserved name in `objects[]` is a §1 conformance failure
(`envelope`), and that entry is never verified as an object, so `objects`
fails too.
A legacy envelope reference is an explanatory diagnostic (v2 §5.4), never a
warning and never a change to any check state.

**Scope.** `run_finalized` with `overall: PASS` means: the control basis was
sealed before the first event, all recorded events are unchanged since
`run_end` was timestamped and are in the recorded order, the run was closed
under one signer, and the named verifier reported PASS against the
pre-sealed control set. It does not establish that every event was captured,
that `eventTime` is true, that no other run took place, that the verifier
measured correctly, or — unless the verifier was given expected signers — who
produced the run. Unstamped events could have been rewritten by anyone able
to seal with the run's certificate until `run_end` was timestamped (§4).
Verifiers SHOULD show this scope next to the verdict.

### 8.1 What verification cannot see

The agent can act first and seal the control basis and chain afterwards;
binding and time are then both consistent. Only tying the seals to the
external effect exposes it: the harness waits for the seal of `tool_call`,
`authorization` and `human_approval` before the tool runs, or the evaluating
verifier puts the target record's modification time in `observed-state` and
checks that the `tool_call` seal lies before it.

### 8.2 Bundle fingerprint

A deterministic fingerprint over everything the verdict depends on, for
caching:

```
one(a)      = { "e": sha256hex(JCS(a.envelope)), "s": sha256hex(JCS(a.signature)), "d": a.objectDigests }
artifacts   = [ { "seq": a.envelope.chain.seq if a whole number in 0…2147483647 (§1), else -1, …one(a) } ] sorted by seq, then e
control     = one(controlArtifact) or null
evaluations = [ one(e) ] sorted by e
payloads    = [ { "uri", "sha256": sha256hex(bytes) } ] sorted by uri
fingerprint = sha256hex(JCS({ "format", "artifacts", "control", "evaluations", "payloads" }))
```

Strings sort by unsigned UTF-16 code units, the order JCS uses for member names
(RFC 8785 §3.2.3); `e` values are lowercase hex, so their order is the same in any scheme.

It is undefined (null) when any envelope or signature is not valid I-JSON.

## 9. Privacy

Object URIs, `actor.id`, `correlationId` and approver references are opaque;
none carries personal data. Payload bytes never reach Sigill. Configuration
objects (instructions, tool manifest, policy) are often confidential:
verification by digest needs only their hashes. An envelope delivered to an
index (§6.1) reveals everything it carries in clear — identifiers, step types and
times, tool names, rule ids, provider request ids, token counts, object URIs, content
types and sizes, and any `detail` or extension member as the producer wrote it — but
never payload bytes, except a policy document the producer chooses to disclose, which
travels with the Control Artifact.

Free text is bounded. A producer MUST NOT seal a step's `detail` longer than 512
characters, an `activity.name`, a `step.approver`, a `step.decision` or an object's
`contentType` longer than 255 characters (characters are Unicode code points, as JSON
Schema `maxLength` counts), or an object's `metadata` or the envelope's `extensions`
whose JSON in the envelope is longer than 2,048 bytes of UTF-8. It refuses such a value
before sealing and never shortens it. An index MAY refuse an artifact that exceeds these
limits. The schemas are unchanged: these are producer rules, and artifacts sealed before
them keep verifying.

## 10. Test vectors

- [`test-vectors/agent-run/`](./test-vectors/agent-run/README.md):
  cross-language vectors — binding digests, and complete bundles with their
  expected verdicts under a deterministic stub signer. Vectors 65–70 pin the §1 integer rule:
  `1.0` and `1e0` are seq 1; `true`, `1.5`, `-1` and `2147483648` fail.
  Vectors 71–78 pin the v2.1 reference form (v2 §5.2, §5.4): runs in the
  locator form, a run that switches form mid-chain, both transitional
  combinations of envelope and object forms, an unknown envelope reference,
  and each reserved envelope name used as an object URI.
- [`test-vectors/10-agent-controlled-run/`](./test-vectors/10-agent-controlled-run/README.md):
  one run sealed for real by the Sigill test tenant (canonical bytes, and the
  profile layer checked offline; signature validity needs the platform).

## 11. Design decisions (record)

- **Three sibling profiles, not an `extensions` block** (2026-10-03): follows
  v2 §2; replaces the earlier extensions-based AgentExecutionProfileV1 draft,
  which never shipped.
- **One signer per run** (2026-10-03): closes forged appends by another
  signer; the evaluation keeps its own signer.
- **Seal every event, timestamp to wrap up** (2026-10-03): 1–3 timestamps per
  run, not one per event. Deliberately deviates from the agent-execution MVP
  proposal's mandatory checkpoint after every consequential event; that is a
  policy option (`consequential: true`) instead.
- **The rewrite window is accepted** (2026-10-03): with the default policy,
  unstamped events can be rewritten by anyone able to seal with the run's
  certificate until `run_end` is timestamped (§4). Shown in the scope text;
  `consequential: true` or a cadence narrows it.
- **A missing Control Artifact fails the run** (2026-10-03): `run_start` must
  bind one, so `run_only` means it was left out, and leaving it out must not
  turn an invalid run into a finalized one.
- **`finalSeq` is `run_end`'s own `seq`**, duplicated in its step block, so
  closure is checkable without trusting the same artifact's chain fields.
- **A Control Evaluation is valid only over its own envelope** (2026-10-03):
  a valid signature whose envelope digest (`pars[0]`) does not match the
  envelope at hand reports `signatureValid: false`, so an edited result can
  never read as valid.
- **Bare UUID `evidenceId`**, as the v2 family core requires. The `urn:uuid:`
  form is accepted by the SDK verifiers (their validator's `format: uuid`
  allows it); a general JSON Schema validator that enforces formats rejects
  it.
- **Locator references** (2026-10-13): follows v2.1 (v2 §3.1, §5.2, §5.4,
  §12). Producers emit `sigill-envelope.json` and `objects/<uuid>`;
  verifiers read both forms per artifact, so runs sealed before the change
  and runs that straddle it stay verifiable. A legacy reference is an
  explanatory diagnostic, never a warning, so no existing verdict changes.
