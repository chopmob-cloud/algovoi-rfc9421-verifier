# algovoi-rfc9421-verifier

[![PyPI](https://img.shields.io/pypi/v/algovoi-rfc9421-verifier?label=PyPI)](https://pypi.org/project/algovoi-rfc9421-verifier/) [![algovoi-jcs-conformance-vectors](https://img.shields.io/badge/algovoi--jcs--conformance--vectors-8A2BE2)](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors)
[![npm](https://img.shields.io/npm/v/@algovoi/rfc9421-verifier?label=npm)](https://www.npmjs.com/package/@algovoi/rfc9421-verifier)
[![Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-green)](./LICENSE)
[![IETF I-D](https://img.shields.io/badge/companion%20IETF%20I--D-draft--hopley--x402--rfc9421--binding--02-blue)](https://datatracker.ietf.org/doc/draft-hopley-x402-rfc9421-binding/)

AlgoVoi-authored reference verifier for
[RFC 9421 (HTTP Message Signatures)](https://www.rfc-editor.org/rfc/rfc9421)
plus
[RFC 9530 (Digest Fields for HTTP)](https://www.rfc-editor.org/rfc/rfc9530).
Python and TypeScript, byte-for-byte parity, Apache 2.0.

Use cases:

- Verify an incoming RFC 9421-signed HTTP request against a known
  public key.
- Re-validate a captured request after it traverses a TLS-re-terminating
  proxy chain (the property pinned in the
  [`rfc9421_proxy_chain_v0`](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors/tree/main/vectors/rfc9421_proxy_chain_v0)
  conformance fixture).
- Build conformance test harnesses anchored to the RFC 8032 Section
  7.1 deterministic Ed25519 reference keypair.

## Packages

| Language | Package | Install |
|---|---|---|
| Python | [`algovoi-rfc9421-verifier`](https://pypi.org/project/algovoi-rfc9421-verifier/) | `pip install algovoi-rfc9421-verifier` |
| TypeScript | [`@algovoi/rfc9421-verifier`](https://www.npmjs.com/package/@algovoi/rfc9421-verifier) | `npm install @algovoi/rfc9421-verifier` |

Both packages are byte-deterministic on identical inputs and tested
against the same RFC 8032 Section 7.1 Test 1 reference fixture.

## Hosted verification endpoint

AlgoVoi runs a public hosted instance of this verifier at
[`verify.algovoi.co.uk/rfc9421`](https://verify.algovoi.co.uk/rfc9421).
No installation required — POST a captured request and get back a full
`VerifyResult` including the reconstructed signing base:

```bash
curl -X POST https://verify.algovoi.co.uk/rfc9421 \
  -H "Content-Type: application/json" \
  -d '{
    "method": "POST",
    "authority": "api.algovoi.co.uk",
    "path": "/checkout",
    "headers": {
      "signature-input": "sig=(\"@method\" \"@authority\" \"@path\" \"content-digest\" \"created\");created=1748534400;keyid=\"test\";alg=\"ed25519\"",
      "signature": "sig=:<base64-signature>:",
      "content-digest": "sha-256=:<base64-sha256>:"
    },
    "body_b64": "<base64-body>",
    "public_key_hex": "<64-char hex>",
    "require_content_digest": true
  }'
```

Rate limit: 60 req/min per IP. No authentication required.

## Quick start

### Python

```python
from algovoi_rfc9421_verifier import verify_request

result = verify_request(
    method="GET",
    authority="api.algovoi.co.uk",
    path="/compliance/attestation",
    headers={
        "content-digest": "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
        "signature-input": (
            'sig=("@method" "@authority" "@path" "content-digest" "created");'
            'created=1778955520;keyid="did:web:api.algovoi.co.uk";alg="ed25519"'
        ),
        "signature": (
            "sig=:Xj1peMjEYi75R/QQFYpU9q/gHwQKYwgt1etjAX1qc0zugTMJoJ86Uhy/jTZ175b3"
            "zFhp0j8cLjmDJvGmySDBAQ==:"
        ),
    },
    body=b"",
    public_key="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
)
assert result.valid
```

### TypeScript

```typescript
import { verifyRequest } from "@algovoi/rfc9421-verifier";

const result = await verifyRequest({
  method: "GET",
  authority: "api.algovoi.co.uk",
  path: "/compliance/attestation",
  headers: {
    "content-digest": "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
    "signature-input":
      'sig=("@method" "@authority" "@path" "content-digest" "created");created=1778955520;keyid="did:web:api.algovoi.co.uk";alg="ed25519"',
    signature:
      "sig=:Xj1peMjEYi75R/QQFYpU9q/gHwQKYwgt1etjAX1qc0zugTMJoJ86Uhy/jTZ175b3zFhp0j8cLjmDJvGmySDBAQ==:",
  },
  body: new Uint8Array(),
  publicKey:
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
});
if (result.valid) console.log("verified");
```

## API surface

| Function | Purpose |
|---|---|
| `verify_request` / `verifyRequest` | High-level: parse all headers, build signing base, verify Content-Digest, verify Ed25519 signature, return a `VerifyResult` with per-step success flags. |
| `verify_signature` / `verifySignature` | Lower-level: caller supplies the signing base; library verifies Ed25519 only. |
| `verify_content_digest` / `verifyContentDigest` | Validate RFC 9530 `Content-Digest` header against a body. SHA-256 and SHA-512 supported. |
| `build_signing_base` / `buildSigningBase` | Construct the RFC 9421 §2.5 signing base from covered components + values. |
| `parse_signature_input` / `parseSignatureInput` | Parse a `Signature-Input` header. Accepts the strict labelled form and the unlabelled real-world form. |
| `parse_signature_value` / `parseSignatureValue` | Parse a `Signature` header. |
| `compute_content_digest` / `computeContentDigest` | Compute a `Content-Digest` header value for a body. |

## Verification hardening options

`verify_request` / `verifyRequest` apply the checks below. Cryptographic verification
alone does not make an authentic request *safe*: these options let the caller enforce
freshness, coverage, and algorithm policy on top of a valid signature. Python uses
snake_case, TypeScript camelCase.

| Option (Python / TypeScript) | Default | Effect |
|---|---|---|
| `required_components` / `requiredComponents` | off | Reject unless every listed component (e.g. `@method`, `@authority`, `@path`) is covered by the signature. Closes request-line-rewrite gaps where a valid signature covers only a narrow set. |
| `require_content_digest` / `requireContentDigest` | `true` | Require a `Content-Digest` header **and** that `content-digest` is a covered component, then verify it against the body. A body not bound to the signature is rejected (no body-swap). |
| `allowed_algorithms` / `allowedAlgorithms` | `{ed25519}` | Algorithm allow-list. An absent `alg` parameter is always rejected (no downgrade-by-omission). |
| `now`, `max_age_seconds` / `maxAgeSeconds`, `max_skew_seconds` / `maxSkewSeconds`, `require_created` / `requireCreated`, `enforce_expires` / `enforceExpires` | age check off; skew 60s; expires enforced | Freshness window. Only *signed* `created` / `expires` are trusted. A stale, not-yet-valid, or expired signature is rejected before the cryptographic check. |
| `nonce_seen` / `nonceSeen` | off | Single-use nonce store probe `(nonce, keyid) -> seen`, called only after the signature verifies. A replayed nonce is rejected; a store error fails closed. |
| `expected_tag` / `expectedTag`, `require_tag` / `requireTag` | off | Enforce the RFC 9421 `tag` parameter (anti cross-protocol reuse). `tag` rides in the signed `@signature-params`, so it is cryptographically bound. |
| `mode` | `rfc9421` | Signing-base construction: `rfc9421` (RFC 9421 §2.5) or the legacy `algovoi-v0`. |

**Always on (no option):** the public key is gated before verification. Non-canonical,
off-curve, and small-order Ed25519 public keys are rejected, and the `Signature` value
must be canonical base64. These close key- and signature-string malleability classes a
basic Ed25519 verify would otherwise accept.

```python
result = verify_request(
    method=..., authority=..., path=..., headers=..., body=..., public_key=...,
    required_components=["@method", "@authority", "@path"],  # coverage policy
    require_content_digest=True,                             # body binding
    require_created=True, max_age_seconds=300,               # freshness window
    nonce_seen=store.seen,                                   # single-use nonce
    allowed_algorithms={"ed25519"},
)
if not result.valid:
    ...  # deny; never treat verification as advisory on a protected route
```

## Scope

- **Algorithms**: Ed25519 only. ECDSA-P256 and RSA-PSS are roadmap.
- **Derived components**: `@method`, `@authority`, `@path`,
  `@target-uri`, `@scheme`, `@status`, plus `created` and `expires`
  parameters. `@request-target`, `@query`, `@query-param` are roadmap.
- **Header forms**: strict labelled `<label>=(...)` and unlabelled
  `(...);created=...` real-world forms both accepted.
- **Content-Digest**: SHA-256 (mandatory per RFC 9530) and SHA-512.
  Other algorithms in the IANA registry are roadmap.

The v0.1.0 surface is sufficient to verify any AlgoVoi production
compliance receipt and the `rfc9421_proxy_chain_v0` conformance
fixture. Multi-algorithm + multi-label support arrives in v0.2.0.

## Conformance fixture

The reference fixture for the verifier is at
[`chopmob-cloud/algovoi-jcs-conformance-vectors/vectors/rfc9421_proxy_chain_v0/`](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors/tree/main/vectors/rfc9421_proxy_chain_v0).
It uses the RFC 8032 Section 7.1 Test 1 deterministic Ed25519 keypair
and includes a `tcpdump` wire-capture record (`E2E_PROOF.md`)
demonstrating that the RFC 9421 headers survive a 3-hop
TLS-re-terminating proxy chain (Cloudflare edge → nginx → FastAPI)
byte-identical.

## Companion IETF Internet-Draft

This library is part of the AlgoVoi substrate that anchors
[`draft-hopley-x402-compliance-receipt-03`](https://datatracker.ietf.org/doc/draft-hopley-x402-compliance-receipt/)
(Independent Submission, Informational; posted 2026-05-23). The
receipt-format audit-chain property in the I-D assumes signed
receipts can be transported and re-verified independently of the
originating gateway — exactly the property this verifier checks.

## Related AlgoVoi substrate packages

| Package | Purpose |
|---|---|
| [`algovoi-substrate`](https://pypi.org/project/algovoi-substrate/) / [`@algovoi/substrate`](https://www.npmjs.com/package/@algovoi/substrate) | JCS RFC 8785 canonicalisation, `action_ref`, transactional lifecycle, compliance receipt builder |
| [`algovoi-audit-verifier`](https://pypi.org/project/algovoi-audit-verifier/) / [`@algovoi/audit-verifier`](https://www.npmjs.com/package/@algovoi/audit-verifier) | Selective-disclosure audit bundle verifier; consumes substrate output |
| **`algovoi-rfc9421-verifier`** / `@algovoi/rfc9421-verifier` | **This package.** RFC 9421/9530 HTTP signature verifier |

## Relationship to the canonicalisation discipline

This package verifies HTTP message signatures per RFC 9421 + RFC 9530 -- a different canonicalisation surface from the AlgoVoi JCS RFC 8785 receipt-body discipline at [docs.algovoi.co.uk/canonicalisation-substrate](https://docs.algovoi.co.uk/canonicalisation-substrate). HTTP signature verification (this package) and receipt-content verification (`algovoi-audit-verifier` + the receipt-format packages) are complementary surfaces: this verifier confirms wire-level message integrity; the AlgoVoi JCS substrate confirms receipt-body canonical integrity. Both are AlgoVoi-authored under sole authorship.

Parties anchoring to the AlgoVoi canonicalisation discipline are recorded in the [Substrate Adopters Registry](https://docs.algovoi.co.uk/adopters); the registry's `canon_version` pin criterion applies to receipt-body artefacts, not to HTTP signatures as such.

## Tests

```bash
# Python (23 tests)
pip install -e python/[dev]
python -m pytest python/tests/ -v

# TypeScript (18 tests)
cd typescript && npm install && npm test
```

Both suites cover:
- Signature-Input / Signature header parsing
- `build_signing_base` for both `algovoi-v0` and `rfc9421` modes
- Content-Digest (RFC 9530) computation and verification
- `verify_signature` (Ed25519 / PyNaCl + @noble/ed25519)
- `verify_request` end-to-end against the `rfc9421_proxy_chain_v0` corpus fixture
- Tamper-detection (wrong path, wrong key, bad body)

## Licence

Apache 2.0. See [`LICENSE`](./LICENSE).

## Author

AlgoVoi (Christopher Hopley, GitHub [`chopmob-cloud`](https://github.com/chopmob-cloud)).
## Attribution

This package is Apache-2.0. Use it freely and build whatever you are building on top of it. The only ask is the one the licence already makes: keep the NOTICE, and name who authored the substrate. To attribute it in your own product, add this to your NOTICE file:

```
This product includes the AlgoVoi substrate,
authored by Christopher Hopley / AlgoVoi (chopmob-cloud), Apache-2.0.
https://docs.algovoi.co.uk/canonicalisation-substrate
```

The full invitation is at https://docs.algovoi.co.uk/canonicalisation-substrate#adopt-the-substrate

## Related

<!-- related:begin -->
Part of the AlgoVoi **identity** category — [browse the identity category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Aidentity).

- [`algovoi-rfc9421-signer`](https://github.com/chopmob-cloud/algovoi-rfc9421-signer): the matching signer, same canonicalisation and test vectors
- [`algovoi-rfc9421-verifier-go`](https://github.com/chopmob-cloud/algovoi-rfc9421-verifier-go): the Go RFC 9421 verifier, byte-parity with Python and TypeScript
- [`algovoi-rfc9421-verifier-rs`](https://github.com/chopmob-cloud/algovoi-rfc9421-verifier-rs): the Rust RFC 9421 verifier, byte-parity with Python and TypeScript
- [`algovoi-rfc9421-ecdsa`](https://github.com/chopmob-cloud/algovoi-rfc9421-ecdsa): the pure ECDSA (P-256/P-384) add-on for the verifier
- [`algovoi-rfc9421-keyid`](https://github.com/chopmob-cloud/algovoi-rfc9421-keyid): the SSRF-guarded keyid resolver for did:key, did:web and HTTPS
- [`algovoi-delegation-ref`](https://github.com/chopmob-cloud/algovoi-delegation-ref): Open, content-addressed delegation references for AlgoVoi Keystone
- [`algovoi-jcs-conformance-vectors`](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors): Conformance vector sets for JCS RFC 8785 canonicalisation across x402, AP2, A2A, MPP receipt anchor sets
- [`algovoi-journey-ref`](https://github.com/chopmob-cloud/algovoi-journey-ref): Open, content-addressed journey references for AlgoVoi Keystone
<!-- related:end -->

- [AlgoVoi substrate hub](https://chopmob-cloud.github.io/): the open JCS (RFC 8785) canonicalisation substrate for agentic payments
- [Canonicalisation substrate docs](https://docs.algovoi.co.uk/canonicalisation-substrate)
- [Agentic payment receipts](https://docs.algovoi.co.uk/agentic-payment-receipts): verifiable receipts across x402, AP2, A2A and MPP
