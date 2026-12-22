# Changelog

All notable changes to `@truetake/verify-aul` are documented here.

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Each TSA anchor label is verified against its own pinned CA.** Both labels were checked against one pooled CA set, so a FreeTSA token labelled `tsa_digicert` passed the DigiCert-named check. A `tsa_freetsa` token must now chain to `freetsa.pem` and a `tsa_digicert` token to `digicert.pem`; a mislabelled token fails with `not verified against the CA pinned for <label> (<name>, <file>)`. A CA supplied with `trustAnchors` / `--trust-anchors` is still accepted under either label. Passing details name the CA: `ca=freetsa.pem (pinned)`, `ca=digicert.pem (pinned)` or `ca=caller-supplied`. Every token TrueTake issued is signed by the authority its label names, so no genuine bundle changes verdict.
- **Anchors carrying the same TSA token count as one check.** Copies are matched on the SHA-256 of the signed `TSTInfo` (new `tstInfoSha256` on `verifyTsaToken`'s result), not on their encoding. The merged check passes only if every copy passes and says `<k> identical <label> anchors counted as one check`. One token that passes under two TSA labels (possible only with a caller-supplied CA) fails the second.
- **New `producer_claims` on the result, and a "Producer claims (unsigned)" line in every report.** It lists the anchor providers the bundle names and its `partial_anchors_reason`, sanitised and capped, with a sentence saying both are unsigned claims made by the bundle's producer. The CLI text and JSON output and the hosted page print it. The verdict rules are unchanged.
- **The hosted page's PASS label** now reads "every anchor in the bundle verified" instead of "all anchors verified".

### Fixed

- **The hosted page stops when the custom Solana RPC URL is invalid.** A malformed or non-`https:` URL showed an error, then verified against the default endpoint and replaced the error with a verdict. No verification runs now until the URL is corrected or cleared and the bundle is dropped or picked again.
- **The hosted page shows only the latest attempt's result, and the same file can be picked twice in a row.** A slower earlier attempt could overwrite a newer result or error.
- **`bundle` and `proof` refuse a file over 10 MB.** They read the whole file without a limit, against spec § 10.10. A file over 10,485,760 bytes now exits 2 with `<label> file exceeds 10 MB cap` before it is parsed or verified. The limit counts the bytes actually read, so a file that grows after its size is checked is still refused; `verify-field` gets the same tighter read. A missing file now reports `could not stat <label> file` instead of `could not read file`.

## [3.0.1] — 2026-12-10

### Fixed

- **The Solana RPC call has a timeout and is retried.** It had neither, so a slow public endpoint could hang the verifier indefinitely, and one node answering "not found" for a transaction the next node has failed a genuine bundle. Each attempt now has a 30-second timeout, and a timeout, a transport failure, an HTTP 408/425/429/5xx, a JSON-RPC error, a response that is not a transaction result and a "not found" are each retried — up to three attempts within 60 seconds, with 1 s and 3 s waits. No further attempt is started with under 5 seconds of the 60 left, so an endpoint that hangs for the full 30 seconds gets two.
- **The RPC response body is read up to 1 MiB.** It was read whole, whatever its size. A longer body is abandoned and counts as no answer (`response too large`).

### Changed

- **An RPC endpoint that gives no answer is reported as "not checked", and the verdict is `partial`, not `fail`.** If the endpoint still cannot be reached, times out, refuses the request (any non-2xx status) or returns a JSON-RPC error, a body with no `result`, a `result` that is neither `null` nor a transaction in the requested base64 encoding, or a body over 1 MiB after the retries, the `anchor:solana` check has status `skip` with details `not checked: <reason> — re-run or use another RPC endpoint`, and the verdict is capped at `partial` — including for a bundle signed by a caller-supplied key with no anchoring wallets named, which has no other cap. It was `fail` with `error: …`. A `fail` now always means a check was refuted or the input was invalid, not that the network was down; a `pass` is unchanged and still needs the anchor to be fetched and verified. The reason names what happened: a failed request carries its underlying cause (`ECONNREFUSED`, …), a JSON-RPC `error` that is not an object is shown as sent, and control characters, ANSI escape sequences included, are stripped from text the endpoint supplied.
- **A `result` that is not a transaction in the requested encoding is "not checked" too.** A 200 response whose `result` is, say, `"rate limited"`, `{"slot": 1}` or a transaction in the parsed-JSON form was taken as the endpoint's final answer and failed the bundle (`RPC response does not contain the raw transaction`). It says nothing about the transaction, so it is now retried and, failing that, not checked.
- **An RPC URL that is not an `http:` or `https:` URL fails the Solana anchor with `invalid RPC URL`, and no request is made.** A URL that cannot be asked is not an endpoint that gave no answer, so this is `fail`, not `partial`.
- **A bundle may carry at most 8 anchors.** A bundle or proof with more than 8 entries in `anchors` is invalid: the `anchors` check fails and the verdict is `fail`, before any anchor is verified or any network request is made. Every anchor is verified, and a Solana anchor now costs up to three requests. Bundles issued by TrueTake carry three. `spec/schema/bundle.v1.json` says `maxItems: 8`, and spec § 4.5 requires the check.
- **The `issuer_anchor` entry always says the anchoring is not tied to the ledger's anchoring wallet.** When the Solana anchor could not be checked it says that as well, instead of in place of it.
- **"Transaction not found" is still `fail`.** An endpoint that answers that it has no such finalized transaction has answered, and that is also what an invented signature looks like. One such answer decides, even if other attempts went unanswered. The details now say how many attempts were made. If a genuine bundle fails this way on a public endpoint, re-run or pass `--solana-rpc`.
- The hosted page's `partial` label covers the new case.

## [3.0.0] — 2026-12-09

### Security

A `pass` verdict now means **TrueTake issued the event**. Before this release it did not: a bundle that no TrueTake ledger ever produced could reach `pass`. All versions through 2.0.0 are affected; upgrade.

- **BREAKING: the server signature is verified against signing keys pinned in the package.** `server_signature` was checked against the public key carried in the bundle's own `signing_keys`, so a bundle signed by any key that it also embedded verified. The signature is now checked against TrueTake's production ledger keys in `src/trust-anchors/signing-keys.ts` (full 32-byte keys; `signing_key_id` only selects one). `bundle.signing_keys` is untrusted and no longer used as key material.
- **BREAKING: the server signature is mandatory on every bundle, Tier 1 proofs included.** The check ran only when `server_signature` and `signing_keys` were both present, so stripping them (or stripping `event` as well) skipped it. A bundle with no signature is now `fail`. The verdict is also guarded where it is formed: no `pass` or `partial` without a passing `server_signature` check. Tier 1 proofs issued without a signature no longer verify and must be re-issued.
- **BREAKING: a TSA token's signer must chain to a pinned CA.** The CMS signature was verified against whatever certificate the token embedded, without validating the chain, so a token from a self-made CA — with any `genTime` — passed. Chain validation is now enforced, certificates inside a token are never trusted, and the signer must be a timestamping certificate (`extendedKeyUsage` exactly `id-kp-timeStamping`).
- **The pinned DigiCert anchor is replaced.** `src/trust-anchors/digicert.pem` was *DigiCert SHA2 Assured ID Timestamping CA* (2016), which does not issue the certificates DigiCert's timestamping service signs with today; that went unnoticed because the chain was never checked. It is now *DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1*, DigiCert's timestamping-only issuing CA.
- **BREAKING: the Solana anchor is verified from the transaction's own bytes and signature.** The check was a substring search for the root over `meta.logMessages` — text any program the transaction invokes can write — with no look at who sent the transaction or whether it succeeded. The verifier now fetches the raw transaction, verifies the fee payer's Ed25519 signature over the message, requires the fee payer to be TrueTake's anchoring wallet (pinned per cluster in `src/trust-anchors/solana-wallets.ts`; production anchors on `mainnet-beta` only), and requires a memo instruction in the signed message whose data is exactly the root. An RPC endpoint can no longer fabricate an anchor; it is trusted only for finality, success (`meta.err === null`) and time. A passing check reports `slot=… payer=…`.
- **Pinned signing keys have validity windows** (new `signing_key_validity` check). A retired key's `notAfter` is compared against the CA-signed `genTime` of the bundle's TSA tokens, so a leaked retired key cannot sign new events. Bundle-supplied timestamps and RPC-reported Solana block times are not used for this.
- **BREAKING: `pass` requires a Solana anchor from a known anchoring wallet.** The server signature covers only the event hash, so the Merkle proof, the anchors and `partial_anchors_reason` are not bound to the issuer by it: the holder of a genuine signed bundle could swap in a single-leaf proof of their own and a fresh public-TSA token, drop the Solana anchor, and still get `pass`. A `pass` now needs at least one `anchor:solana` check that passed with its sender checked against a known wallet set — the pinned `SOLANA_ANCHOR_WALLETS` for a bundle signed by a pinned key, `solanaAnchorWallets` for a bundle signed by a caller-supplied key that named wallets. A bundle with no failing check but no such anchor is `partial`, and its result carries an `issuer_anchor` check (status `skip`) saying the anchoring is not tied to the ledger's anchoring wallet. Unchanged: a bundle signed by a caller-supplied key where the caller named no wallets still has its Solana sender unchecked and can still `pass`. A production bundle with only TSA anchors, which was `pass`, is now `partial`.
- **Over-long base58 strings are rejected before decoding.** The anchor's `signature` comes from the bundle and was base58-decoded — quadratic work — before any length check. Strings longer than 88 characters (a signature) or 44 (an address) are now refused without decoding.
- **Signing-key windows are parsed as strict RFC 3339 instants.** `notBefore` / `notAfter` went through `Date.parse`, which accepts timezone-less and non-ISO strings and reads them in the machine's local timezone, so the same window could mean a different instant on different verifiers. A `Z` or numeric offset is now required (`2026-01-01T00:00:00Z`); anything else throws. On a caller-supplied key, `notBefore: null` is now accepted as "no lower bound", as `notAfter: null` already was (it used to throw); pinned keys still require both bounds.

### Added

- `VerifyOptions.signingKeys` and the CLI flag `--signing-keys <path>`: additional ledger signing keys to trust, for bundles from non-production environments. The file is either an array of `{ public_key_base64url, not_before?, not_after? }` or a JWK Set saved from an environment's `/.well-known/ledger-public-key.json`. Keys supplied this way are the caller's responsibility. The file is validated when it is read — each key must decode to 32 bytes, each date must be an RFC 3339 instant, `not_after` must not precede `not_before` — so a malformed file is a usage error (exit 2) rather than exit 1, the code for a `fail` verdict. A JWK Set in which any key has a `status` other than `active` is rejected whole, with an error naming the key by `kid`: a JWK Set has no validity windows, so a retired key must be listed in the array format with an explicit `not_after`.
- `VerifyOptions.solanaAnchorWallets` and the CLI flag `--solana-anchor-wallets <addr[,addr...]>` (also `--solana-anchor-wallets=<...>`; on `bundle`, `proof` and `verify-field`): the anchoring wallets of a ledger whose key was supplied through `signingKeys`. With it, such a bundle's Solana anchor must be signed by one of those wallets, and the bundle needs such an anchor to `pass`. Without it, the sender of such a bundle's Solana anchor is unchecked and reported as such. On the CLI each address must be base58 decoding to 32 bytes; a bad value is a usage error (exit 2).
- `SIGNING_KEYS`, `SOLANA_ANCHOR_WALLETS` and the `PinnedSigningKey` / `SigningKey` types are exported from the package root.
- Three reference vectors: `fail-missing-signature`, `fail-untrusted-signing-key` and `fail-retired-signing-key`. Each reuses a pass vector's real TSA tokens, so the signature is the only thing wrong with it.
- `checkSolanaAnchorTransaction` / `parseSolanaTransaction`, exported from the package root: the offline part of the Solana check, tested against a recorded real TrueTake mainnet anchor (`src/__fixtures__/truetake-mainnet-anchor.json`).
- `src/forgery.test.ts`: forged bundles run through the production entry point, each asserted to fail on the specific check that should reject it.

### Changed

- **BREAKING (result shape):** `server_signature` now appears in the checks of every result, and a new `signing_key_validity` check follows the anchor checks. A passing `server_signature` carries `details: "key=<id> (pinned|caller-supplied)"`. A result capped at `partial` for lack of an issuer-bound anchor ends with an `issuer_anchor` check of status `skip`.
- **BREAKING (reference vectors):** every bundle vector is now signed by a fixtures key whose private seed is public (`spec/fixtures-trust-anchors/signing-keys.ts`). The vectors produce their documented verdicts only when those keys are supplied as additional trusted keys; against the production key set they all fail on `server_signature`, by design. `fail-trust-anchor-mismatch` now fails on certificate-chain validation (it previously failed on an ASN.1 parse error and never reached the trust check).
- `spec/v1.md` is revised in place — § 1.0 (soundness statement), § 4.3, § 4.5, § 4.6, § 5 (pass invariant, issuer-bound anchor), § 6.2, § 6.3, § 7 — and `spec/schema/bundle.v1.json` now requires `server_signature` and `signing_key_id` on every bundle. `bundle_schema_version` stays `1`: the wire format gains no fields, and the earlier algorithm is not kept as an alternative because accepting it is never safe.
- The hosted verifier's verdict labels state what was established ("signed by TrueTake's ledger key; all anchors verified") instead of "bundle fully verified". PARTIAL reads "anchoring incomplete or not tied to TrueTake's anchoring wallet".
- `npm run fixtures:generate:offline` now also re-signs the bundle vectors (deterministic), and CI gates on byte-equality of all of `spec/test-vectors/`.

### Changed

- `bin.verify-aul` in `package.json` drops its leading `./` (`npm pkg fix`). npm already stored it that way when publishing 2.0.0, and warned that it had "auto-corrected" the field; this removes the warning. The published CLI is unaffected.
- CI now audits the workflows with [zizmor](https://docs.zizmor.sh) and fails the `ci` check on any High finding. To pass it, the publish job in `release.yml` and the build job in `pages.yml` no longer restore a dependency cache (`package-manager-cache: false`), and their checkouts no longer keep the git token. Every action is now pinned to the commit of a release tag, named in a comment: `actions/checkout` v6.0.2 and `actions/setup-node` v6.4.0, the same code as the untagged commits pinned before. The published package is unaffected.

## [2.0.0] — 2026-10-27

### Changed

- **BREAKING:** `engines.node` is now `>=24`; Node 20 and 22 are no longer supported. CI tests Node 24 and 26, and the workflows' non-matrix jobs read `.nvmrc` (24.22.1). There are no API or behavior changes.

## [1.1.0] — 2026-04-21

**Field-disclosure support.** Stable promotion of the `1.1.0-alpha.{0,1,2}`
development train. The full alpha sequence landed upstream integration
(TrueTake platform commit side; see TrueTake/platform#544) with
cross-implementation byte-equality verified end-to-end before this
promotion. No behavioral differences versus `1.1.0-alpha.2`.

### Added

- **`verify-field` CLI subcommand** — verifies a single-field Merkle
  disclosure against its companion verification bundle. Flags:
  `--disclosure <path>`, `--bundle <path>`, `--candidate <VALUE>`, and
  `--candidate-file <path>` (mutually exclusive with `--candidate`;
  prefer it for sensitive values to avoid argv leakage). Mandatory
  `verifyBundle` step, strict 64-char lowercase hex `event_hash`
  binding, and `event_root` binding
  (`disclosure.root === bundle.event.metadata.event_root`) — no escape
  hatch. The two bindings together anchor the disclosure's Merkle root
  to the signed + Solana-anchored event; without Binding B, a forged
  disclosure paired with an attacker-chosen candidate would walk
  self-consistently.
- **Field-commitment primitives** in `src/field-commitment.ts` —
  `canonicalizeFieldValue`, `computeLeafHash`, `verifyFieldProof`,
  `DISCLOSABLE_FIELDS`, `ENCODING_VERSION`, `FieldCommitmentError`.
  Used by the CLI handler internally and re-exported on the `./testing`
  subpath (`import { … } from '@truetake/verify-aul/testing'`) for
  cross-implementation parity fixture generation. Not on the `.` entry
  point — external verifier implementations should work from spec §10
  and the disclosure test vectors, not from package imports.
- **Spec §10** — *Field-disclosure bundles (v1)*. Normative prose for
  leaf / node prefixes, 16-byte salt, per-field canonicalization
  (`approver.email` → NFC + trim + lowercase; other paths reserved),
  disclosure payload shape, the two §10.7 bindings (`event_hash`
  identity + `root` tree commitment), and the §10.8 verification
  algorithm. Includes §10.10 operational guidance (Solana RPC trust,
  10 MB payload cap, argv-leak caveat, release cadence for new
  `field_path` values).
- **`spec/schema/disclosure.v1.json`** — JSON Schema for the
  field-disclosure payload. Five required fields (`field_path`, `salt`,
  `merkle_path`, `root`, `event_hash`), `additionalProperties: false`
  so unspecified keys cause schema validation to fail.
  `scripts/check-schema-vectors.ts` routes vectors to the bundle or
  disclosure schema based on the presence of `field_path`.
- **Four disclosure test vectors** under `spec/test-vectors/`:
  `field-commitment-pass` (primitives happy path), `-binding` (bound
  to `tier2-pass.json`'s `event_hash` — exercises the CLI end-to-end),
  `-nfc` (NFD → NFC invariant pin), `-fail` (tampered root). External
  verifier implementations MUST use all four.
- **Cross-implementation byte-equality fixture** at
  `spec/test-vectors/platform-parity/field-commitment.json` — copied
  from a parallel commit-side implementation (not distributed with this
  package). `src/platform-parity.test.ts` asserts this package's
  `computeLeafHash` reproduces the committed `expected_leaf_hashes`
  byte-for-byte, catching drift between the two implementations.
- **Split fixtures generator** — `npm run fixtures:generate:offline`
  emits only the deterministic field-commitment vectors (no network,
  no fresh CA keys). CI gates byte-equality on the offline outputs via
  `git diff --exit-code`. `npm run fixtures:generate` retains the full
  behavior (offline + network).

### Design notes

- **Disclosures never carry the committed value on the wire.** The
  spec deliberately omits a `field_value` field and the schema's
  `additionalProperties: false` rejects it. Verification works by the
  verifier supplying a candidate out-of-band (e.g. `--candidate`) and
  folding via `computeLeafHash`; a wrong candidate produces a leaf that
  does not fold to `root`. A disclosure at rest therefore leaks nothing
  beyond an opaque salt + hash, preserving the commit side's "row-level
  DB compromise never leaks committed values directly" guarantee.
- **Mandatory `verifyBundle` step in the CLI** — pins the active
  TrueTake public key via the package's embedded trust anchor, validates
  the Ed25519 signature, confirms `event_hash` is included in a
  Solana-confirmed batch Merkle root. Without it, a hostile actor could
  fabricate a bundle + disclosure pair whose internal arithmetic is
  self-consistent.

### Migration from `1.0.0`

No breaking changes to existing public API (`verifyBundle`, bundle
verification types, trust-anchor fingerprints). The `verify-field`
subcommand and the `./testing` subpath are purely additive. The alpha
train during development briefly required a `field_value` field on
disclosure payloads, but that was never released as stable — `1.0.0`
consumers have nothing to migrate.

### Notes

- **Release cadence for `field_path`.** Adding a new supported
  `field_path` to spec §10.4 requires a minor-version bump here —
  verifiers older than the bump MUST reject the new path. A future
  release MAY adopt a declarative `canonicalization` field inside the
  disclosure payload to decouple field additions from verifier release
  cadence; not in scope for v1.
- **Alpha history.** The development train `1.1.0-alpha.{0,1,2}` was
  published during downstream integration; those versions are preserved
  on npm under the `next` dist-tag and in git tags but are superseded
  by this release. Git log and GitHub Releases carry the alpha-by-alpha
  diff for anyone needing that history.

## [1.0.0] — 2026-04-20

**First stable release.** The API, CLI flags, and bundle format (`bundle_schema_version: 1`) are now covered by semver — no breaking changes until a new major version.

### Added

- `spec/v1.md` — stable specification, promoted from `spec/v1.0-rc.1.md`. The RC window closed without substantive external feedback; the normative text is unchanged from `rc.1`. Future breaking changes bump `bundle_schema_version` and land in a new `spec/v2.md` document.

### Changed

- `package.json.version` → `1.0.0`. Workflow's `dist-tag` logic routes this to `latest` automatically.
- Spec filename renamed `spec/v1.0-rc.1.md` → `spec/v1.md`. All repo references (README, `src/index.ts` header, JSON Schema description, `spec/README.md`) updated in lockstep.
- `spec/README.md` § Versioning rewritten: spec filename tracks `bundle_schema_version` (v1, v2, ...) rather than the RC cycle.

### Migration

No migration needed for consumers pinned at `0.1.0-alpha.4` — the API surface and bundle shape are identical. Bump the pin to `1.0.0` at your convenience. A `next` dist-tag release channel remains for future pre-release testing.

## [0.1.0-alpha.4] — 2026-04-17

**First OIDC-provenance alpha to land on npm.** [Sigstore transparency entry 1331751100](https://search.sigstore.dev/?logIndex=1331751100). Repository visibility flipped to public as a Unit 9 side-effect — `npm publish --provenance` rejects private-repo provenance. `github-pages` deploy branch policy updated to allow `v*` tag refs. Hosted UI live at https://truetake.github.io/verify-aul/.

### Added (between alpha.0 and 1.0.0, rolled up)

- **Unit 4b: all four crypto-bearing reference test vectors** (`tier1-pass`, `tier2-pass`, `partial-missing-anchor`, `fail-trust-anchor-mismatch`) now contain real cryptographic material and verify end-to-end against the production trust anchors. Pass / partial vectors carry real RFC 3161 TimeStampTokens minted against FreeTSA + DigiCert by `spec/generate-fixtures.ts`. The mismatch vector's token is signed by a local fixtures CA (new, under `spec/fixtures-trust-anchors/`) whose SHA-256(SKI) is pinned in `spec/fixtures-trust-anchors/fingerprints.ts` and asserted disjoint from production by `scripts/check-fingerprints-disjoint.ts`.
- `spec/tools/fetch-tsa.ts` — RFC 3161 `TimeStampReq` issuer that POSTs to a TSA and unwraps the returned `TimeStampToken`. Pure pkijs; no external TSA client dep.
- `spec/tools/fixtures-ca.ts` — local CA + TSA signing cert generator plus a `TimeStampToken` signer that wraps a `TSTInfo` in CMS `SignedData`. Used only for the mismatch vector; never ships in the npm tarball.
- `npm run fixtures:generate` — orchestrates the above. Requires network (contacts FreeTSA + DigiCert). Regenerated vectors end up with fresh TSA `genTime` + fresh RSA signatures; their verdicts stay stable.

### Changed (between alpha.0 and 1.0.0, rolled up)

- `src/spec-vectors.test.ts` now asserts a concrete verdict on every vector (was: 4 deterministic + 4 placeholder-marker-only). Uses `verifyBundle` from the production API — no test-only override needed, because the pass / partial vectors are signed by real pinned CAs.
- `scripts/check-schema-vectors.ts` no longer skips placeholder vectors; it validates all eight.
- Removed the OIDC debug step from `release.yml`. It served its purpose during the alpha.0–alpha.3 troubleshooting; production publishes don't need it.

### Plan delta

- Static vectors intentionally omit Solana anchors. The static-vector format can't carry a real Solana tx signature without every test run round-tripping to a devnet RPC; the Solana verification code path is exercised by `src/core.test.ts` with mocked `fetch`.

## [0.1.0-alpha.4] — 2026-04-17

**First OIDC-provenance alpha to land on npm.** [Sigstore transparency entry 1331751100](https://search.sigstore.dev/?logIndex=1331751100). Repository visibility flipped to public as a Unit 9 side-effect — `npm publish --provenance` rejects private-repo provenance. `github-pages` deploy branch policy updated to allow `v*` tag refs. Hosted UI live at https://truetake.github.io/verify-aul/.

### Fixed

- **Release workflow now uses Node 24** in the publish job. The alpha.3 attempt to `npm install -g npm@latest` under Node 22 failed with `Cannot find module 'promise-retry'` (a known mid-swap glitch when npm 10 upgrades itself to npm 11+). Node 24 ships with npm 11+ by default, sidestepping the self-upgrade entirely. CI (`ci.yml`) continues to test the published package against Node 20 and Node 22 — only the publish job lifts to 24.
- **Pages actions downgraded to v4 SHAs.** `upload-pages-artifact@v5` consumed `upload-artifact@v7`'s new immutable blob storage; `deploy-pages@v5` couldn't download the resulting blob across jobs (produced `BlobNotFound` in the deploy step). Rolling both back to v4 restores the cross-job artifact handoff.

## [0.1.0-alpha.3] — 2026-04-17

### Fixed

- **npm Trusted Publishing.** Node 22 LTS ships with npm 10.x; npm Trusted Publishing (OIDC) requires npm ≥ 11.5.1. Without the upgrade, `npm publish` sends an unauthenticated PUT (the registry answers 404 — npm's opaque "not found or not authorized" response — without even attempting the OIDC token exchange). The release workflow now runs `npm install -g npm@latest` before `npm publish`, and logs the resolved `npm --version` so future regressions surface in logs. This was the root cause of the 404s on alpha.0 / alpha.1 / alpha.2; the TP config was correct the whole time.
- **Pages deploy BlobNotFound.** `actions/configure-pages` moved back into the `build` job. The two Pages actions (`configure-pages` and `upload-pages-artifact`) must share a job because `upload-pages-artifact` writes configuration that `deploy-pages` later reads. Splitting them broke that handoff. Build gains `pages: read` + `id-token: write`; the compromise-containment split still holds because `deploy` retains the actual `pages: write` (deployment) privilege and `build` cannot call `deploy-pages`.

## [0.1.0-alpha.2] — 2026-04-17

### Fixed

- `pages.yml` moved `actions/configure-pages` from the `build` job (which had only `contents: read`) to the `deploy` job (`pages: write`). The `Resource not accessible by integration` error from alpha.1 is gone.

### Added (temporary — will be reverted)

- Debug step in `release.yml` that prints OIDC token claims for npm Trusted Publishing troubleshooting. Remove once we confirm the first OIDC publish lands.

## [0.1.0-alpha.1] — 2026-04-17

### Fixed

- `web/index.html` CSP meta tag collapsed to a single line so the `pages.yml` verbatim-grep check passes. The policy content is unchanged.

### Notes

- `v0.1.0-alpha.0` was tagged and its provenance statement was signed + published to the Sigstore transparency log ([entry 1331465970](https://search.sigstore.dev/?logIndex=1331465970)), but the subsequent npm `PUT` returned 404 — likely because the Trusted Publisher configuration was saved to npmjs.com a moment after the workflow had already started. The `0.1.0-alpha.0` version was never published to the npm registry and the tag is effectively dead. `0.1.0-alpha.1` is the first version to land on npm via OIDC.

## [0.1.0-alpha.0] — 2026-04-17

### Added

- **Library.** ES module `verifyBundle` port from platform `lib/verify-aul/`. Isomorphic — runs under Node ≥20 and in modern browsers via WebCrypto. Pinned CA trust anchors (FreeTSA, DigiCert) validated by SubjectKeyIdentifier SHA-256 at module load.
- **Testing subpath.** `verifyBundleForTesting` reachable only via `@truetake/verify-aul/testing`. Accepts a `trustAnchorFingerprints` override so fixtures-CA test vectors can be exercised without polluting the production pin set.
- **CLI.** `npx @truetake/verify-aul bundle <file>` / `proof <file>`. Flags `--trust-anchors`, `--solana-rpc`, `--json`, `--verbose`. Exit codes 0 pass, 1 fail/partial, 2 usage error.
- **Bundle format spec.** [`spec/v1.0-rc.1.md`](./spec/v1.0-rc.1.md) — normative prose, verdict truth table, trust-anchor pinning mechanism, RFC 2119/8174/8785/6962/3161/5652 cited normatively. 60-day RC window from publish date.
- **JSON Schema.** [`spec/schema/bundle.v1.json`](./spec/schema/bundle.v1.json) — source of truth for structural validation.
- **Test vectors.** Four deterministic reference vectors in `spec/test-vectors/` — `fail-unsupported-version`, `fail-tampered-event`, `fail-bad-merkle`, `fail-bad-anchor`. Four placeholder vectors (marked `_TODO_unit_4b`) pending the fixtures CA generator.
- **Static verifier UI.** Vanilla-DOM + esbuild page hosted at [truetake.github.io/verify-aul/](https://truetake.github.io/verify-aul/). Strict CSP meta, no framework, no telemetry. Ships `MANIFEST.sha256` for reproducible-build verification.
- **MIT license.**
- **Supply-chain posture.** `npm publish --provenance` via GitHub Actions OIDC Trusted Publishing; tag-ancestor-of-main guard; `repository.url` drift guard; all third-party Actions SHA-pinned; `npm ci --ignore-scripts` on every CI job; CI-enforced inline-PEM vs file-PEM sync + fingerprint disjointness + spec-schema-vector coherence checks.
- **Solo-maintainer Ruleset on `main`.** PR required, `ci` status check, no force-push / deletion, no admin bypass. See [`SECURITY.md`](./SECURITY.md) §4 for the posture details and deferred controls that activate when a second maintainer onboards.

### Known gaps (tracked toward `v1.0.0`)

- Four crypto-bearing test vectors in `spec/test-vectors/` (the `*_pass` and `partial-missing-anchor` and `fail-trust-anchor-mismatch` ones) are shape-only placeholders. A fixtures-CA generator in `spec/generate-fixtures.ts` is the blocker. Deterministic vectors cover the remaining four verdict paths.
- Repository is currently private during the alpha window; will flip public before `v1.0.0`.

## [0.0.0-rc.0] — 2026-04-17

### Added

- **Scope-claim publish.** One-time manual publish to own the `@truetake/verify-aul` name on npm before Trusted Publishing could be configured (npm requires the package to exist before Trusted Publisher config is available). No provenance attestation on this version. Not recommended for use — install `0.1.0-alpha.0` or later.
