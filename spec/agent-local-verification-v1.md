# Agent Local Verification v1 — Specification

**Status:** v1, draft. Changes are additive; a breaking change is a new version.
**Verifies:** the JAdES binding of [AiEvidenceEnvelopeV2](./ai-evidence-envelope-v2.md) §5, as the agent
profiles use it ([common rules](./agent-profiles-common-v1.md) §8)
**Standards:** RFC 7515, RFC 7518, RFC 7797 (JWS); ETSI TS 119 182-1 V1.2.1 (JAdES); RFC 3161, RFC 5816
(timestamps); RFC 5652 (CMS); RFC 5280 (certificates); RFC 4514 (names)

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Problem

A run is verified by handing each artifact's signature and digests to a *signature verifier*
(common rules §8; `BlindObjectsVerifier` in the SDKs). Until now the only one was the blind
`POST /seal/verify-objects` endpoint. Evidence that can only be checked by asking its issuer is
not independent evidence.

The **local verifier** is a second signature verifier with the same contract. It runs in the
verifier's own process, opens no connection, needs no account, and trusts only the certificates
its caller lists. Everything else about run verification — chain, order, binding, timestamp
policy, enforcement, evaluations — is unchanged and is not specified here.

Its rule of thumb: when it cannot check something, it reports less validity or less trust,
never more.

## 2. Trust store

The caller supplies three lists of X.509 certificates:

| List | A certificate here means |
|---|---|
| `signerAnchors` | "I trust this certificate, and what it issued, to identify the signer of evidence." |
| `tsaAnchors` | "I trust this certificate, and what it issued, to timestamp." |
| `qualifiedTsaAnchors` | The same, and: "I took it from the EU trusted lists." |

An anchor MAY be a root, an intermediate, or the signing certificate itself. Nothing else is
trusted: a certificate carried in a signature or a token is material for building a path, never
a reason to trust it. A local verifier MUST NOT download certificates or trusted lists.
`qualified` is therefore the caller's statement about an anchor, not a finding of the verifier.

A **certificate**, wherever this specification reads one (`x5c`, a token's certificates, an
anchor), is exactly one DER-encoded X.509 certificate: not PEM text, not a container, and with
nothing after it. Anything else is not a certificate.

## 3. The signature

Input: one JWS in General or Flattened JSON Serialization, and a map from URI to lowercase hex
SHA-256 digest.

1. **Entries.** The entries are the members of `signatures`, or the JWS itself when flattened. An
   entry is *usable* when its protected header is **strict JSON** — UTF-8, no repeated member
   names, no `NaN` or `Infinity`, nested at most 64 levels — and I-JSON (common rules §1), with
   a string `alg` and a `sigD` whose `mId` is `http://uri.etsi.org/19182/ObjectIdByURIHash` and
   whose `pars` and `hashV` are non-empty arrays of equal length. A usable entry whose `alg`
   starts with `ML-DSA` is the *hybrid* entry; every other usable entry is a *candidate*. With
   no candidate the result is not valid, with no objects and an error.
2. **One entry decides.** The candidates are evaluated in order (step 3). The first valid one is
   *the* entry; when none is valid, the first candidate is. Validity, object claims, the
   certificate and the timestamp are all taken from that one entry (envelope v2 §7).
3. **A candidate is valid** when all of these hold:
   1. `x5c` is a non-empty array and `x5c[0]` is base64 of a certificate (§2): the signer's
      (RFC 7515 §4.1.6). When it is not, the candidate is not valid and reports no certificate;
      a later entry never takes its place. Other `x5c` entries are path material, and one that
      is not a certificate is left out.
   2. `crit`, when present, is an array of strings naming only `sigD` and `b64`, each present in
      the header (RFC 7515 §4.1.11); `sigD` is listed in `crit` (TS 119 182-1 §5.1.9); `b64`,
      when present, is a boolean, and `false` only when listed in `crit` (RFC 7797 §6).
   3. `x5t#S256`, when present, equals the base64url SHA-256 of `x5c[0]`; otherwise `x5t#o`,
      when present with a string `digAlg` of `sha-384`/`S384` or `sha-512`/`S512`, has that
      digest of `x5c[0]` as its base64 `digVal`.
   4. `b64` is `false`. (With `b64` absent or `true` the signed digests are of base64url-encoded
      objects, which digests of the raw bytes cannot verify.)
   5. `sigD.hashM` is `S256` or `sha-256`, and every `hashV` entry is base64url of 32 octets.
   6. The signature value verifies, with the public key of `x5c[0]`, over the octets
      `ASCII(protected) || "."` — the JWS Signing Input with an empty payload, the payload being
      detached and represented by `sigD` (TS 119 182-1 §5.2.8). Supported `alg` values:
      `RS256/384/512` (RSASSA-PKCS1-v1_5), `PS256/384/512` (RSASSA-PSS, MGF1 with the same hash,
      salt length equal to the hash length) and `ES256/384/512` (ECDSA, signature `R || S`),
      RFC 7518 §3.3–§3.5. The key MUST fit the algorithm: an RSA key of at least 2048 bits for
      `RS*`/`PS*`; P-256, P-384 or P-521 for `ES256`, `ES384`, `ES512`, with `R` and `S` of the
      curve's octet length. Any other `alg` is not valid.
4. **Objects.** For each index `i` of the entry's `pars`: the object's URI is `pars[i]`; it
   *matches* when a digest is supplied for that URI and — with leading and trailing space, tab,
   CR and LF removed, and lowercased — equals the hex of `hashV[i]`. A URI without a supplied
   digest is listed in `missing`. Supplied URIs the entry does not sign are listed in
   `unreferenced`, in Unicode code-point order.
5. **Hybrid.** `pqc` is `absent` without a hybrid entry and `not_checked` with one: v1 does not
   verify ML-DSA signatures.
6. **Complete** is: valid, every object matches, and `pqc` is `absent`.

## 4. The signer's certificate

Reported: `subject` and `issuer` as strings, `notAfter` as `YYYY-MM-DDThh:mm:ssZ`, and `trust`:

| `trust` | Meaning |
|---|---|
| `trusted_chain` | A path from `x5c[0]` to a certificate of `signerAnchors` holds at the judging time. |
| `valid_untrusted_chain` | A path holds to a self-signed certificate that is not an anchor. |
| `self_signed` | `x5c[0]` is self-signed and not an anchor. |
| `issuer_distinct` | No path holds. |

**Judging time.** The verification time the caller gives (default: now) — unless the signature
carries a timestamp that is valid (§5) **and** whose `trust` is `trusted_chain` or `qualified`:
then it is that timestamp's `genTime`. Only a clock the caller trusts says when a signature
existed. Anyone can mint a token and date it as they like; if such a token moved the judging
time, the key of an expired certificate would become usable again by dating a signature back.

**A path** is `x5c[0]`, then repeatedly a certificate from the other `x5c` entries or the
anchors that issued the previous one, at most 8 issuing certificates, preferring an anchor at
each step. For every link, the issuer's encoded subject equals the certificate's encoded issuer,
the certificate states the same signature algorithm inside and outside its signed part
(RFC 5280 §4.1.1.2), and the issuer's key verifies the signature with one of the **signature
algorithms** below. Every certificate of the path MUST be within its validity period at the
judging time. In addition:

- The first certificate (the signer's, or in §5 the TSA's): a key usage extension, when present,
  includes `digitalSignature` or `nonRepudiation` (RFC 5280 §4.2.1.3). As an evidence signer its
  extended key usage, when present, does not include `id-kp-timeStamping`: a TSA's certificate
  (RFC 3161 §2.3) is not a signer's.
- Every issuer: `basicConstraints` with `cA` true, a `pathLenConstraint`, when present, not
  smaller than the number of CA certificates below it, and `keyCertSign` when it has a key usage.
- No certificate of the path carries name constraints, policy mappings, policy constraints or
  `inhibitAnyPolicy` — critical or not — or a critical extension other than basic constraints,
  key usage, extended key usage, subject alternative name and certificate policies, or the same
  extension twice (RFC 5280 §4.2). This verifier does not enforce those constraints, so it
  withholds trust from a path that has them. (Certificate policies need no processing once the
  three policy extensions above are refused: RFC 5280 §6.1 then cannot fail on a policy.)

**Signature algorithms** of certificates and tokens: RSASSA-PKCS1-v1_5; RSASSA-PSS whose
parameters state the hash, MGF1 with the same hash, a salt of the hash's length and the default
trailer, and nothing else; ECDSA with a key on P-256, P-384 or P-521 — each with SHA-256,
SHA-384 or SHA-512, and an RSA modulus of at least 2048 bits. A signature this verifier cannot
check exactly as declared is not verified.

A local verifier may thereby report less trust than a full RFC 5280 §6 validation, never more.

**Names.** `subject` and `issuer` are RFC 4514 strings: the RDNs in reverse order joined by
`,`, the attributes of a multi-valued RDN in encoded order joined by `+`, each `type=value`.
`type` is `CN`, `L`, `ST`, `O`, `OU`, `C`, `STREET`, `DC` or `UID`, else the dotted OID. `value`
is the octets of a UTF8String, PrintableString, IA5String, NumericString or VisibleString read as
UTF-8, of a BMPString as UTF-16BE, of a T61String as ISO 8859-1, escaped per RFC 4514 §2.4; any
other type, or octets that do not decode, is `#` followed by the lowercase hex of the value's
DER encoding. A name never makes a verdict fail.

## 5. The signature timestamp

The timestamp is the first token of the first `sigTst` in the entry's `etsiU`. An element of
`etsiU` is a JSON object (clear incorporation) or base64url of strict JSON (§3 rule 1;
TS 119 182-1 §5.3.1); an element that is neither is passed over. The token is the `val` of the
first `tstTokens` member: base64 with no line breaks or other characters.

The signature has **no timestamp** when there is none, when `val` is not base64, or when its
octets are not a CMS `SignedData` with content type `id-ct-TSTInfo`, exactly one `SignerInfo`
(RFC 3161 §2.4.2) and a `TSTInfo` whose `genTime` is a DER GeneralizedTime (UTC with `Z`,
seconds, no trailing zeros in a fraction).

The token's signature is **valid** when all of these hold:

1. The TSA's certificate is among the token's certificates, selected by the signer identifier:
   the issuer's encoded bytes and the serial number, or the subject key identifier. A member of
   the set that is not a certificate is left out, or makes the token unreadable (no timestamp)
   where an implementation's CMS reader refuses the set (§7).
2. That certificate has a critical extended key usage whose only purpose is
   `id-kp-timeStamping` (RFC 3161 §2.3), and is within its validity period at `genTime`.
3. The signed attributes contain, each exactly once and with exactly one value (RFC 5652 §11):
   `content-type` = `id-ct-TSTInfo`; `message-digest` equal to the digest of the `TSTInfo`
   octets under the signer's digest algorithm, which is SHA-256, SHA-384 or SHA-512; and
   `signing-certificate-v2` (RFC 5816) or `signing-certificate` (RFC 3161 §2.4.2) whose first
   certificate hash is that of the TSA's certificate. When both are present, v2 decides.
4. The signature verifies over the DER encoding of the signed attributes as a `SET OF`
   (RFC 5652 §5.4), with a signature algorithm of §4 whose hash is the signer's digest algorithm.
5. The message imprint, with SHA-256, SHA-384 or SHA-512, is the digest of **the
   base64url-encoded JWS Signature Value** — the ASCII of the entry's `signature` member
   (TS 119 182-1 §5.3.4).

Reported: `genTime` (`YYYY-MM-DDThh:mm:ss[.fff]Z`), `tsaName` (the last common name of the TSA
certificate's subject that reads as text, else its subject as in §4), `signatureValid` (1–5), and `trust`: `untrusted` unless 1–4
hold; then `qualified` when a path (§4, judged at `genTime`, built from the token's
certificates) leads to `qualifiedTsaAnchors`, `trusted_chain` when one leads to `tsaAnchors`,
else `untrusted`. A token that fails only rule 5 is a genuine token over something else: its
`trust` is still reported, and `signatureValid` is false.

## 6. What a local verifier does not check

- **Revocation.** No OCSP response or CRL is fetched or read, including `rVals` in `etsiU`. A
  program that presents a local verifier's results to a person MUST say so
  (`revocation: not_checked`); the SDKs' documentation of the verifier says so. A caller who
  needs revocation checks the reported certificates itself.
- **A TSA certificate after its token.** A TSA's certificate is judged at the token's own
  `genTime`, as timestamp validation without later proof does. A TSA key that leaks after its
  certificate expires could therefore date new tokens into the past. Renewing timestamps before
  that expiry (an archive timestamp) is what protects old evidence; v1 does not read one.
- **ML-DSA.** A hybrid seal is never `complete` (§3 rule 5).
- **The trusted lists.** §2.
- **The signer's purpose beyond §4.** Which certificates may sign evidence is the caller's
  choice of anchors.
- Anything about what the signed objects mean. That is the run verifier's part.

## 7. Agreement between implementations

**The SDKs** MUST give the same result for every input of the vectors (§9) and SHOULD for every
input. They MAY differ on a token or certificate that is not well-formed DER or CMS in a way
this specification does not name — for example signed attributes stored unsorted, a certificates
set with a member that is not a certificate, a time outside what a platform's date type holds, a
certificate with a string its type does not allow (a PrintableString holding `&`) that one
platform's X.509 reader refuses — and on numbers in a header beyond what I-JSON can state
exactly: one implementation may read it and the other report no timestamp, no certificate, or no
usable entry. Either result is within §1's rule of thumb.

**The signature service.** For the same signature and digests, a local verifier and
`POST /seal/verify-objects` agree on `signatureValid`, `complete`, `objects`, `missing`,
`unreferenced`, `pqc` (given SHA-256 digests only) and the timestamp's `genTime` and
`signatureValid` for evidence the service issued. They MAY differ in:

- `trust`: each judges against its own anchors, and a local verifier applies §4's judging-time
  and first-certificate rules. The service also reports `platform` for the Sigill Platform
  Seal, where a local verifier given that certificate reports `trusted_chain`; both count as
  trusted in run verification. The service may report `unknown` for a TSA; a local verifier
  never does.
- `tsaName`, the spelling of `subject` and `issuer`, and the text of `error`: display values.
- Evidence that is malformed in ways §3 and §5 refuse.

## 8. Command line

Both SDKs ship `sigill-verify-run`:

```
sigill-verify-run <bundle.json> --trust <pem> [--tsa-trust <pem>] [--qualified-tsa-trust <pem>]
                  [--payload [<uri>=]<file>]... [--expected-signer <x5t#S256>]... [--at <time>] [--json]
```

- It verifies the bundle (common rules §8) with the local verifier and prints a result line, the
  verdict, the checks, every finding and warning, the signer certificates with their `trust`,
  that revocation was not checked, and the scope statement of common rules §8.
- **Trust decides the result.** A run that is consistent but sealed by a certificate that is not
  `trusted_chain`, or timestamped by an authority in neither `--tsa-trust` nor
  `--qualified-tsa-trust`, is one anyone could have made: each is a finding and the result is
  failed.
  - *Where the run's signer is judged.* In a `run_finalized` run, on the Control Artifact and
    events that carry a valid timestamp from a trusted authority (the Control Artifact and
    `run_end` always do). The other events are sealed by the same certificate (common rules §3)
    and bound by the chain between those two timestamps, so they existed while a trusted clock
    saw the certificate valid: a run stays verifiable after its certificate has expired. In any
    other run, on every artifact.
  - *Evaluations.* A Control Evaluation may have a signer of its own and is outside that chain
    (common rules §3, §8). Its signer is judged on the evaluation itself, timestamped or not: an
    evaluation by a signer that is not `trusted_chain` is a finding, although it never changes
    the run verdict. Every evaluation in the bundle is accounted for: one that the run verifier
    does not report as valid — including one it refuses before looking at its signature — is a
    finding too, because its signer was never established.
  - *`--expected-signer`* pins the run to those certificates (common rules §8), or with `<x5t#S256>.<mark>` to one
    organisation under a shared certificate (common rules §3.1), and adds the
    pinned certificates found in the bundle to the signer anchors. A pinned certificate is thus
    trusted without its issuer, but only within its validity at the judging time: a pin does not
    waive expiry.
  - Nothing replaces the timestamp condition.
  - `--trust` is one list for the run's signer and for evaluation signers. Listing the anchor
    of an independent evaluator therefore also admits it as a run signer; to accept an
    evaluator without that, pin the run with `--expected-signer`.
- Each of `--trust`, `--tsa-trust` and `--qualified-tsa-trust` that is given MUST hold at least
  one certificate; a file without one is an input error. An option given with an empty value is
  given, not omitted.
- Signatures are read in General or Flattened serialization alike (common rules §2), also when
  looking for pinned certificates and for the digests `--payload` matches.
- `--payload <uri>=<file>` supplies an object's content. `--payload <file>` supplies it for every
  signed object whose SHA-256 the file has; a file that matches none is a finding. This is how
  someone holding a document, and not its opaque URI, checks it against a run.
- `--at` is the verification time: `YYYY-MM-DDThh:mm:ss` (a real date, hour 00–23, year 1970–9998),
  an optional fraction of 1 to 6 digits, and `Z` or `±hh:mm` with minutes up to 59 and an offset
  of at most 14:00 (RFC 3339, upper case); anything else is an input error. It is the judging
  time of §4 for every certificate without a trusted timestamp of its own.
- Exit code: `0` the run is `run_finalized` with no trust finding and no unmatched file; `1` it
  is `run_invalid`, or has a trust finding or an unmatched file; `3` it is `run_open` with none
  of those; `2` the input could not be read or the arguments are wrong.
- Text from the bundle and its certificates is printed as text: in the plain report and in
  error messages every control and format character is shown as a `\uXXXX` escape.
- It MUST NOT open a network connection, and needs no credentials.

## 9. Test vectors

[`test-vectors/17-local-verification/`](./test-vectors/17-local-verification/README.md):
60 signatures and 12 runs with real signatures over a throwaway PKI, each with the trust store,
the verification time and the result every implementation MUST reproduce; the runs also state
the command line's exit code, some with extra arguments. In addition, both SDKs verify the seals of
[`10-agent-controlled-run`](./test-vectors/10-agent-controlled-run/README.md), which the Sigill
service issued with tokens from three public timestamp authorities.

## 10. Decisions and open questions

- **The same contract, not a new verifier.** A local verifier plugs in where the remote one
  does, so no run-level rule exists twice.
- **Only a trusted clock moves the judging time.** §4. The first draft used any valid token.
- **The library reports, the command line decides.** `verify_agent_run` keeps its meaning with
  any verifier: a consistent run is `run_finalized`, and missing trust is a warning. A program
  whose exit code people script against cannot leave trust to a warning (§8).
- **No revocation in v1.** Reading embedded `rVals` needs OCSP and CRL validation of its own;
  until that is specified and tested, saying "not checked" is the honest result.
- **No trusted-list handling.** Parsing the EU lists is a product of its own. The caller exports
  the certificates it relies on.
- **Less than RFC 5280, never more.** §4 states the path rules both SDKs implement, and makes
  what they do not enforce a reason to withhold trust.
- **Open:** ML-DSA verification, once both SDKs' platforms provide it; `rVals`; archive
  timestamps (§6).
