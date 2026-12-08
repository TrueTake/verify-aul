# `fail-tampered-event.json`

**Expected verdict:** `fail`

**Exercises:** Check 2 — `canonical_recompute`. The declared `event_hash` was computed from an *untampered* version of the event (`foo: "bar"`), but the bundle ships the *tampered* event (`foo: "TAMPERED"`). The verifier recomputes `SHA-256(canonicalize(event))`, gets a different hash, and records `canonical_recompute` as `fail`.

**Why this vector is deterministic:** RFC 8785 canonicalization is deterministic; SHA-256 is deterministic; no cryptographic fixtures are required to exercise the detection.

**Expected check records:**

- `bundle_schema_version` → `pass`
- `canonical_recompute` → `fail` (hash mismatch)
- `server_signature` → `pass` (the fixtures active key signed the declared `event_hash`; the signature is over the hash, so it cannot notice that the shipped `event` no longer matches it — that is Check 2's job)
- `signing_key_validity` → `pass` (active key, no TSA timestamp to compare)
- No Merkle/anchor checks because `status: "pending"` has no proof / anchors.

**Verdict:** `fail` (because any check fail → fail, even on a pending bundle).

**Note:** `canonical_recompute` is the only failing check. The bundle is validly signed by the fixtures active key so that the vector isolates Check 2: a valid signature over `event_hash` says nothing about an `event` that does not hash to it. (With no fixtures keys supplied, `server_signature` fails as well.)
