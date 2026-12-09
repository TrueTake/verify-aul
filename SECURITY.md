# Security Policy

## 1. Contact

Report security issues privately to **security@truetake.com**.

Please do **not** file a GitHub issue for security-sensitive reports.

## 2. Supported versions

Only the most recently published version on npm is supported. Older versions are unsupported and may be deprecated via `npm deprecate` without further notice when a security patch ships.

| Version | Supported |
|---|---|
| Latest published on npm | Yes |
| All earlier versions | No |

## 3. Response SLA

- **Acknowledge** receipt of a report within 48 hours.
- **Initial assessment** and coordinated-disclosure timeline within 5 business days.
- **Fix window** depends on severity and complexity; communicated in the initial assessment.

## 4. Security posture (v1, solo maintainer)

This repository operates with a **single maintainer** during initial release. Supply-chain integrity rests on the following controls, all of which work with one human in the loop:

- **npm Trusted Publishing (OIDC provenance)** — every tarball carries a Sigstore attestation binding it to a specific commit + workflow + build log. No long-lived `NPM_TOKEN`.
- **SHA-pinned GitHub Actions** — every third-party Action is pinned to a 40-character SHA (not a tag), with the tag it was resolved from in a trailing comment. Tag mutation attacks (e.g. `tj-actions/changed-files`, Trivy/TeamPCP) are neutralized by pinning.
- **Workflow security audit in CI** — the required `ci` check runs [zizmor](https://docs.zizmor.sh) over `.github/` and fails on any High finding. It runs `--offline`, so the audits that query GitHub's API (impostor commits, known-vulnerable actions) are left to a manual run: `uvx zizmor@<version> .github` with a `GH_TOKEN`, using the version pinned on the step. zizmor is downloaded from its GitHub release and sha256-checked. Medium findings are not yet gated.
- **No dependency cache in the publish or Pages jobs** — `release.yml` and `pages.yml` set `package-manager-cache: false`, so nothing another workflow run wrote to the Actions cache can reach a published package or the hosted UI. Both install with `npm ci` from the lockfile.
- **`npm ci --ignore-scripts` in CI** — neutralizes the most common supply-chain vector (lifecycle scripts in transitive deps).
- **Public commit visibility** — once the repository goes public, every change is auditable by anyone.
- **Split Pages build/deploy with scoped permissions** — the `build` job has `contents: read` + `pages: read` (which `configure-pages` needs to read the Pages site) and cannot deploy; the `deploy` job has `pages: write` + `id-token: write` only and does not run arbitrary build code.
- **Environment-level tag restriction on publish** — the `npm-publish` environment's deployment-branch rule restricts workflow runs to tag refs (`refs/tags/v*`), so a `main`-triggered rogue workflow cannot satisfy the OIDC environment claim.
- **CI-enforced trust-anchor checks** — inline-PEM vs. file-PEM byte equality, fingerprint validity, pinned signing-key self-consistency (each key id re-derived from its key bytes), and disjointness between the production and fixtures sets for both CA anchors and signing keys (see `scripts/check-trust-anchor-fingerprints.ts` and `scripts/check-fingerprints-disjoint.ts`).
- **Forgery regression suite** — `src/forgery.test.ts` runs bundles TrueTake never issued (self-signed, unsigned, self-made TSA, retired key) through the production entry point and asserts each is rejected on the specific check that should reject it. It also covers a genuine signature wrapped in attacker-made anchoring, which must not reach `pass` (next point).
- **`pass` requires an anchor from the pinned anchoring wallet** — the server signature covers only the event hash, so the Merkle proof, the anchors and `partial_anchors_reason` in a bundle are not bound to the issuer by it: the holder of a genuine signed bundle can replace them with a self-made single-leaf proof and a fresh public-TSA token, and every check passes. A `pass` verdict therefore requires at least one Solana anchor that passed with its sender checked against a known wallet set — the wallets pinned in `src/trust-anchors/solana-wallets.ts` for a bundle signed by a pinned key, or the caller's `solanaAnchorWallets` for a bundle signed by a caller-supplied key. Without one, a bundle with no failing check is `partial`, with an `issuer_anchor` entry in the report. The single exception is a bundle signed by a caller-supplied key where the caller named no wallets: there is nothing to hold its anchors to, its Solana sender is reported as unchecked, and it can still `pass`. That case never arises with the pinned production keys.

### Controls deferred until a second maintainer onboards

The following controls require **two humans** to be meaningful and are intentionally **not enforced in v1**:

- `required_approving_review_count: 1` + `require_code_owner_review: true` on the `main` Ruleset.
- `required_signatures: true` (enforced signed commits + tags at merge).
- `.github/allowed-signers.txt` maintained as a tag-signing identity allowlist.
- A second human added to `CODEOWNERS` for `src/trust-anchors/`, `src/core.ts`, `src/signing-keys.ts`, `src/tsa.ts`, `src/solana.ts`, `.github/`, `web/`, `spec/schema/`.
- Hardware-key (WebAuthn) requirement enforced at GitHub-org and npm-org admin level.
- Repository-deletion webhook alerting to a maintainer-controlled channel.

Activation is a one-line Ruleset edit + a CODEOWNERS commit — no code changes.

### Accepted residual risks (v1)

- **The pinned ledger signing keys are the issuer trust root, and nothing in this repository can check them against TrueTake's KMS.** `src/trust-anchors/signing-keys.ts` is the single file that decides whose signatures verify. CI checks that it is self-consistent, not that it is correct. A change to it must be compared against the KMS public key out-of-band.
- **The Solana RPC endpoint is trusted for finality and time, and nothing else.** The verifier checks the anchor transaction's own Ed25519 signature against the pinned anchoring wallet and reads the batch root from the signed bytes, so an endpoint cannot fabricate an anchor. It can still claim that a genuinely signed transaction was finalized and succeeded when it was not, or misreport its slot. Proving inclusion would take a light client, which is out of scope. An endpoint that gives no answer at all (unreachable, timed out, refusing, erroring) leaves the anchor unchecked: the verdict is then `partial` at best, never `pass`, so an outage or a blocked endpoint cannot stand in for a verified anchor.
- **The pinned anchoring wallet (`src/trust-anchors/solana-wallets.ts`) cannot be checked against KMS from this repository**, for the same reason as the signing keys.
- **A consistent same-PR substitution of both inline PEM and file PEM by the sole maintainer is not prevented.** The CI check catches *inconsistent* updates (file vs. inline drift) but cannot distinguish a malicious consistent edit from a legitimate rotation. Detection relies on downstream diff review after the fact; downstream consumers should pin exact versions (`0.1.0-alpha.0`, not `^0.1.0`) and review release notes on every bump.
- **The maintainer's GitHub account credentials are a single point of failure.** 2FA alone does not defeat real-time proxy phishing. **Recommended** (not mandated): enable WebAuthn/hardware-key as the sole 2FA method on the maintainer's GitHub account and on any npm-org admin. Low cost; closes the realistic credential-theft vector.

## 5. Signing-key rotation and revocation

TrueTake's ledger signing keys are pinned in `src/trust-anchors/signing-keys.ts`, each with a validity window.

**Routine rotation.** One patch release (a) adds the new key with its `notBefore` and `notAfter: null`, and (b) sets the outgoing key's `notAfter` to the latest anchor time of any batch containing an event it signed — the cutover time plus the anchoring delay, read from the ledger, not estimated. Publish the release **before** the cutover where possible: a verifier that predates it rejects bundles signed by the new key.

**A retired key's bundles need a TSA anchor.** Once a key has a `notAfter`, a bundle it signed passes `signing_key_validity` only if the bundle carries a verified TSA anchor whose `genTime` falls inside the key's window. Solana block times are not trusted for this check, so a Solana anchor alone does not satisfy it: such a bundle verifies `fail` from the release that sets `notAfter` onward. Every batch must therefore have a verified TSA anchor **before** the key that signed its events is retired. Before setting a `notAfter`, confirm from the ledger that every batch containing an event the outgoing key signed has at least one TSA anchor.

**Compromise.** If a key is believed leaked while still active, set its `notAfter` to the last moment it is known to have been under TrueTake's sole control. Bundles timestamped after that verify `fail`, including genuine ones signed in the exposure window; those events need re-issuing under the new key. Then follow the advisory steps in § 6.

A key is never deleted from the pin set while bundles it signed are still expected to verify: removing it fails every bundle it ever signed. Bounding it with `notAfter` is the revocation.

## 6. Emergency revocation outline

If a pinned CA fingerprint must be revoked (for example, because a CA is compromised or a pinned certificate is misissued):

1. Maintainer publishes a patch release that removes the fingerprint from `TRUST_ANCHOR_FINGERPRINTS` and the associated `.pem` file from `src/trust-anchors/`.
2. `npm deprecate` is used to mark all prior versions as unsafe, with a link to the advisory.
3. `spec/v1.md` is updated with the revocation rationale and the affected fingerprint's retirement window.
4. A GitHub Security Advisory is filed, cross-referenced from the npm deprecation notes.

**Asymmetry note:** the hosted UI at `truetake.github.io/verify-aul/` is force-repointed on the next Pages deploy. Exact-pin downstream consumers are stuck on the revoked version until they bump — the advisory is the forcing function. Consumers who pin `^0.1.x` will pick up the fix automatically but are exposed to the wider risks of loose pinning on a security-critical dependency.

The detailed rotation runbook is maintained internally; this one-page outline is the public-facing commitment.
