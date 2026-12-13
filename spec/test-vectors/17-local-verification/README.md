# Test vectors 17 — local verification

Vectors for [Agent Local Verification v1](../../agent-local-verification-v1.md): the signature
verifier that needs no service.

Unlike the stub-signed vectors of [`agent-run/`](../agent-run/README.md), everything here is
signed for real: JWS signatures over a throwaway test PKI and RFC 3161 tokens from a throwaway
test TSA. The data is fictional (ACME AS, `NTRNO-999999999`, voucher 4471).

```
17-local-verification/
├── signatures.json   60 cases: one signature, the digests supplied, the trust store, the result
├── runs.json         12 cases: a whole run bundle, the trust store, the run verdict, the CLI's exit code
├── trust/            the PEM files the cases name
│   ├── signer-anchors.pem          the root the signer's certificate chains to
│   ├── tsa-anchors.pem             the root of the test TSA
│   ├── qualified-tsa-anchors.pem   the root of a second TSA, listed as qualified
│   └── self-signed-seal.pem        a self-signed signing certificate, for the cases that list it
└── _generate.py      how they were made
```

## A case

| Member | |
|---|---|
| `name`, `about` | What the case shows. |
| `at` | The verification time (§4: the judging time of a signature without a valid timestamp). |
| `trust` | `signer`, `tsa`, `qualifiedTsa`: a file under this directory, or `null` for an empty list. |
| `signature`, `digests` | `signatures.json`: the input of §3. |
| `bundle` | `runs.json`: an agent run bundle (common rules §7). |
| `cliExit`, `cliArgs` | `runs.json`: the exit code of `sigill-verify-run` for this bundle, trust store and time, with the extra arguments of `cliArgs` when present (spec §8). |
| `expected` | The result. `signatures.json`: every member must be reproduced exactly. `runs.json`: `verdict`, the listed `checks`, and substrings that some finding (`findingsContain`) or warning (`warningsContain`) must contain. |

An implementation passes when it reproduces `expected` for every case, with no network access.

## What the signature cases cover

| Cases | |
|---|---|
| 01–04 | Valid seals: PS256 with a timestamp, RS256, ES256, PS384. |
| 10–12 | Objects: one changed character, a missing digest, a digest for a URI that was never signed. |
| 20–25 | The signature and its header: a changed value, a digest replaced after signing, an algorithm that does not fit the key, `b64` absent, `sigD` not critical, a certificate reference that names another certificate. |
| 30–35 | The signer's chain: an unlisted root, self-signed, no path, the leaf as an anchor, an expired certificate without and with a timestamp. |
| 40–47 | The timestamp: over other bytes, from an unlisted TSA, qualified, a TSA certificate with a second purpose or a non-critical EKU, no signing-certificate attribute, the older ESSCertID, bytes that are no token. |
| 50–52 | A hybrid entry, two classical entries, no usable `sigD`. |
| 60–66 | What a signature must not get away with: an expired or not-yet-valid signer dated by an untrusted TSA, an unreadable or non-DER `x5c[0]`, a 1024-bit RSA key, `hashM` other than SHA-256, a header nested too deep. |
| 70–7b | The signer's certificate: a key not for signatures, a TSA certificate, a CA certificate, a SHA-224 certificate signature; a subject that needs escaping; a CA with policy mappings; RSASSA-PSS with the checked parameters and with another salt; a CA key on P-224; a T61String name; a repeated extension; two different algorithm statements. |
| 80–87 | More tokens: a repeated attribute, two signers, differing hashes, base64 with a line break, a repeated member in the `etsiU` component, a TSA certificate that has expired since, RSASSA-PSS with the checked parameters and with another MGF hash. |
| 90–92 | Supplied digests: space and case, other padding, the order of unreferenced URIs. |

The runs: 01 verifies; 02 has one changed character; 03 is verified by someone who trusts another root; 04 is a
consistent run anyone could have made (a self-signed certificate copying the real subject, a TSA of the forger's
own); 05 is sealed with the key of an expired certificate and dated back by such a TSA. The library verdict of
03–05 is `run_finalized` with a warning; the command line exits 1. 06 is run 01 read in 2028, after its
certificate expired: exit 0, because its timestamps are from while it was valid. 07 was sealed after the expiry and
is pinned with `--expected-signer`: exit 1, a pin does not waive expiry. 08 is run 01 under another root, pinned to
the seal certificate itself: exit 0. 09 adds a Control Evaluation by an independent verifier under the anchors:
exit 0. 10 adds one by a certificate nobody listed, its timestamp removed: the run verdict is unchanged, the exit
code is 1. 11 is run 08 with every signature in Flattened serialization: exit 0. 12 carries an evaluation the run
verifier refuses before it reads the signature (its envelope is not I-JSON): exit 1, not a pass for want of a verdict.

## Regenerating

```
pip install -e ".[dev]"
python spec/test-vectors/17-local-verification/_generate.py
```

The generator creates new private keys on every run and discards them, so it writes new, equally
valid files: these vectors are **not byte-reproducible**, and CI does not regenerate them. The
expected results are declared in the generator, never taken from a verifier. Regenerate only to
add a case, and commit the whole directory together.
