# `fail-untrusted-signing-key.json`

**Expected verdict:** `fail`

**Exercises:** Check 3 — `server_signature` is verified against the verifier's trusted key set, never against keys carried in the bundle (§ 4.3, § 6.2).

This is `tier2-pass.json` re-signed by a key that is in no trusted set, with that key embedded in `signing_keys` the way a real bundle embeds the ledger's key. It is fully self-consistent:

- `SHA-256(canonicalize(event)) === event_hash`;
- `server_signature` is a **valid** Ed25519 signature over `event_hash` by the key in `signing_keys[0]`, and `signing_key_id` is that key's correctly derived id;
- the Merkle proof reconstructs the root;
- both anchors are real FreeTSA and DigiCert tokens over that root.

A verifier that takes the public key from `signing_keys` accepts this bundle. It is the shape of a forgery: generate a key pair, write an event, sign it, have the root timestamped.

**Expected check records:**

- `bundle_schema_version` → `pass`
- `canonical_recompute` → `pass`
- `server_signature` → `fail` (signing key `P8SPyYOqcIrvZzMa` is not a trusted ledger signing key)
- `merkle_inclusion` → `pass`
- `anchor:tsa_freetsa` → `pass`
- `anchor:tsa_digicert` → `pass`

**Verdict:** `fail`. `server_signature` is the only failing check, and it fails the same way whether or not the fixtures signing keys are supplied — the signing key here is deliberately not one of them.

**The key.** Its private seed is `SHA-256` of the `untrusted` label in `spec/fixtures-trust-anchors/signing-keys.ts`. It stands in for an attacker's key.

**Generation:** derived from `tier2-pass.json` by the signing phase of `npm run fixtures:generate:offline`. Deterministic.
