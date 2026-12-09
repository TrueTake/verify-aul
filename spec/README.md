# `spec/` — Bundle format specification

This directory holds the normative artifacts for `@truetake/verify-aul`.

| Path | Purpose |
|---|---|
| [`v1.md`](./v1.md) | Normative prose. Defines the bundle format, verification algorithm, verdict truth table, and (§10) the field-disclosure bundle format. |
| [`schema/bundle.v1.json`](./schema/bundle.v1.json) | JSON Schema — source of truth for structural validation of verification bundles. |
| [`schema/disclosure.v1.json`](./schema/disclosure.v1.json) | JSON Schema — source of truth for structural validation of field-disclosure bundles (§10). |
| [`fixtures-trust-anchors/`](./fixtures-trust-anchors/) | **Fixtures-only** CA fingerprints and PEMs, and the fixtures ledger signing keys (public private seeds). Never ship with a production verifier. |
| [`test-vectors/`](./test-vectors/) | Reference test vectors — bundle vectors plus field-disclosure vectors (§10.9). Each JSON vector has a co-located `.md` sibling describing intent. |
| [`test-vectors/platform-parity/`](./test-vectors/platform-parity/) | Frozen cross-implementation byte-equality fixture copied from TrueTake's internal commit-side implementation (§10.9). |
| [`generate-fixtures.ts`](./generate-fixtures.ts) | Script that regenerates the fixtures CA, mints TimeStampTokens, signs every bundle vector with the fixtures signing keys, and derives the signature-failure vectors. The offline + signing phases are deterministic and gated on byte-equality in CI. |

## Fixtures vs. production anchors

- **Production anchors** (`src/trust-anchors/`) ship with the published package. They are real public CAs (the FreeTSA root, DigiCert's G4 timestamping CA) — a TSA token's signer must chain to one of them — plus TrueTake's production ledger signing keys (`signing-keys.ts`), which `server_signature` is verified against. The CA SKI SHA-256s are pinned in `src/trust-anchors/fingerprints.ts`. The pinning protects against silent substitution.
- **Fixtures anchors** (`spec/fixtures-trust-anchors/`) are local-only: a fixtures CA (signs the one token that must be rejected) and fixtures ledger signing keys (sign every bundle vector). A CI check enforces that the production and fixtures sets — CA fingerprints and signing keys alike — have **empty set-intersection**.

No production private key exists outside TrueTake's KMS, so the vectors cannot be signed by a production key. The test suite verifies them by passing `FIXTURES_SIGNING_KEYS` as `VerifyOptions.signingKeys`; the CLI equivalent is `--signing-keys spec/fixtures-trust-anchors/signing-keys.json`. Verified without them, every vector fails on `server_signature` — and the suite asserts that too.

## Spec authoring conventions

- **Versioning.** The spec document's filename tracks `bundle_schema_version` (`v1.md`, `v2.md`, ...); a new major version is cut only when a breaking change to the bundle format or verification algorithm lands. Minor clarifications amend the current spec in place with a dated changelog entry. The JSON Schema's filename tracks the same number (`bundle.v1.json` → `bundle.v2.json` only on a breaking bundle change).
- **Prose vs. schema normativity.** The JSON Schema is normative for structural validation; the prose is normative for semantics (what the fields mean, how to compute verdicts). In case of conflict, fix both — never let them drift.
- **Test vectors are part of the spec.** A change to the verdict truth table, the algorithm order, or any field's semantics **MUST** include updated vectors with expected-verdict annotations in the `.md` sibling.
