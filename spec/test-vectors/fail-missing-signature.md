# `fail-missing-signature.json`

**Expected verdict:** `fail`

**Exercises:** Check 3 — `server_signature` is mandatory on every bundle (§ 4.3), and the pass invariant of § 5.

This is `tier1-pass.json` with `server_signature` and `signing_key_id` removed. Everything else is intact and genuine: the Merkle proof reconstructs the root, and both anchors are **real** RFC 3161 tokens from FreeTSA and DigiCert over that root.

That is exactly why it must fail. Anyone can ask a public timestamping authority to timestamp any hash, so a bundle with valid anchors and no signature proves only that *someone* had a hash timestamped. Nothing ties it to the ledger.

**Expected check records:**

- `bundle_schema_version` → `pass`
- `server_signature` → `fail` (bundle is not signed)
- `merkle_inclusion` → `pass`
- `anchor:tsa_freetsa` → `pass`
- `anchor:tsa_digicert` → `pass`

**Verdict:** `fail`. `server_signature` is the only failing check.

**Schema-invalid on purpose.** `schema/bundle.v1.json` requires `server_signature` and `signing_key_id`, so this vector does not validate — and `scripts/check-schema-vectors.ts` asserts that it does not. It exists to pin the rule that a verifier enforces the signature requirement itself (§ 3.1) rather than assuming schema validation already happened.

**Generation:** derived from `tier1-pass.json` by the signing phase of `npm run fixtures:generate:offline`. Deterministic.
