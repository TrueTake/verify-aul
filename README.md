# @truetake/verify-aul

Open-source verifier for TrueTake [Authorized Use Ledger](https://www.truetake.com) (AUL) bundles.

## What this verifies

A **verification bundle** is the evidence envelope for a single AUL event:

- Canonical event fields (who did what, when, with which artifact hashes) — Tier 2 bundles only.
- The ledger server's Ed25519 signature over the event hash.
- A Merkle inclusion proof tying the event to a batch root.
- RFC 3161 TSA tokens over the batch root, each labelled with the authority that issued it (FreeTSA or DigiCert). A token is accepted under a label only if it chains to the CA pinned for that authority (or to a CA you supply with `--trust-anchors`). The bundle chooses which anchors to include: a pass does not show that both authorities timestamped it.
- A Solana memo transaction carrying the batch root.

This package runs the verification checks locally and returns a `pass` / `partial` / `fail` verdict.

### What `pass` means

**TrueTake issued this event, and it was anchored.** Specifically:

- the event hash was signed by a TrueTake ledger signing key **pinned in this package** (`src/trust-anchors/signing-keys.ts`) — not by a key the bundle supplies — and the bundle was timestamped while that key was valid;
- for a Tier 2 bundle, the event fields hash to that event hash;
- the hash is included in a Merkle root that every anchor in the bundle attests to, with each TSA token's signer chaining to the CA pinned for the authority its label names;
- at least one of those anchors is a Solana transaction signed by TrueTake's anchoring wallet, **pinned in this package** (`src/trust-anchors/solana-wallets.ts`).

The signature is what makes the event TrueTake's. The anchors on their own only show that some hash existed at some time: anyone can have any hash timestamped. A bundle with no signature, or signed by any other key, is `fail` regardless of its anchors.

The Solana anchor is what makes the *anchoring* TrueTake's. The signature covers only the event hash, so someone holding a genuine signed bundle could swap in a Merkle proof and a public-TSA timestamp of their own making, and every check would still pass. They cannot make TrueTake's wallet sign their root. So a bundle with nothing wrong with it but no Solana anchor from the pinned wallet is **`partial`, not `pass`**: the report carries an `issuer_anchor` entry saying the anchoring is not tied to the ledger's anchoring wallet. `partial` is also the verdict for a bundle still awaiting anchoring, or one that says an anchor provider failed (its `partial_anchors_reason`).

`partial_anchors_reason` and the list of anchor providers are claims made by the bundle's producer. The signature does not cover them, so removing an anchor or editing that list changes no check: a bundle with its DigiCert anchor removed and an empty `partial_anchors_reason` is still `pass` if what remains verifies. Every report says so in a "Producer claims (unsigned)" line. Anchors that carry the same signed TSA token count as one check, however the copies are encoded, and one token cannot pass under two labels.

The keys ship in the package, so verification needs no key lookup and no call to TrueTake. The cost is that a key rotation needs a package update: a verifier older than the rotation rejects bundles signed by the new key.

## Install

```bash
npm install @truetake/verify-aul
```

```typescript
import { verifyBundle } from '@truetake/verify-aul';

const result = await verifyBundle(bundle);
console.log(result.verdict); // 'pass' | 'partial' | 'fail'
```

## CLI

```bash
# Verify a Tier 2 bundle (event + signature + anchors).
npx @truetake/verify-aul bundle ./some-bundle.json

# Verify a Tier 1 proof (signature + anchors, no event fields).
npx @truetake/verify-aul proof ./some-proof.json

# Verify a single-field Merkle disclosure against its companion bundle (spec §10).
npx @truetake/verify-aul verify-field \
  --bundle ./bundle.json --disclosure ./disclosure.json \
  --candidate alice@example.com
```

Exit codes: `0` pass, `1` fail/partial/error, `2` usage error.

All three subcommands accept `--signing-keys <path>` and `--solana-anchor-wallets <addr[,addr...]>` (see [Bundles from non-production environments](#bundles-from-non-production-environments)), `--trust-anchors <path>`, `--solana-rpc <url>`, `--json` and `--verbose`. Each value flag also takes the `--flag=value` form. `verify-aul --help` lists them.

### `verify-field` — sensitive candidate values

`--candidate <VALUE>` leaks the disclosed value to argv (`/proc`, `ps`, shell
history, CI logs). For anything resembling PII, prefer `--candidate-file`,
which reads UTF-8 file contents (minus a single trailing newline):

```bash
npx @truetake/verify-aul verify-field \
  --bundle ./bundle.json --disclosure ./disclosure.json \
  --candidate-file ./candidate.txt
```

### Bundles from non-production environments

The package pins TrueTake's **production** signing keys only. A bundle from a staging or preview environment is signed by a different key and verifies `fail` unless you opt that key in:

```bash
# Save the environment's published keys once, from a source you trust...
curl -fsS https://<environment-host>/.well-known/ledger-public-key.json > ledger-keys.json
# ...then pass them explicitly.
npx @truetake/verify-aul bundle ./some-bundle.json --signing-keys ./ledger-keys.json
```

```typescript
await verifyBundle(bundle, { signingKeys: [{ publicKeyBase64Url: '…' }] });
```

Keys supplied this way are trusted on your say-so: a bundle signed by one can `pass`. Never take them from the bundle you are verifying. The report marks which kind of key verified the signature (`pinned` or `caller-supplied`).

**The `--signing-keys` file** takes one of two shapes. A malformed file is a usage error (exit `2`), not a verdict.

- A JSON array of `{ "public_key_base64url": "…", "not_before"?: "…", "not_after"?: "…" }`. The key is the raw 32-byte Ed25519 public key in unpadded base64url (43 characters). `not_before` / `not_after` bound the anchor time of bundles the key signed; each is an RFC 3339 instant with `Z` or a numeric offset (`2026-01-01T00:00:00Z`, `2026-01-01T02:00:00+02:00`) — a date with no timezone is rejected, since it would mean a different instant on every machine — or `null` / absent for no bound.
- A JWK Set, as served by `/.well-known/ledger-public-key.json`. A JWK Set has no validity windows, so every key in it is accepted for any anchor time. That is only right for an active key: **if any key in the set has a `status` other than `active`, the whole file is rejected**, with an error naming the key (by `kid`). To trust a retired key, list the keys in the array format and give that key an explicit `not_after`.

**Anchoring wallets.** A bundle signed by a supplied key is not held to TrueTake's production anchoring wallet. Name that environment's wallet(s) to hold it to them instead:

```bash
npx @truetake/verify-aul bundle ./some-bundle.json --signing-keys ./ledger-keys.json \
  --solana-anchor-wallets <address>[,<address>...]
```

```typescript
await verifyBundle(bundle, { signingKeys: [/* … */], solanaAnchorWallets: ['<address>'] });
```

Each address is base58 and must decode to 32 bytes; anything else is a usage error (exit `2`). The flag works with `bundle`, `proof` and `verify-field`, and only affects a bundle whose signature was verified by a supplied key. With wallets named, the bundle's Solana anchor must be signed by one of them, and — exactly as for production bundles — it needs such an anchor to `pass`; without one it is `partial`. With no wallets named, the report marks the Solana anchor `sender not checked` and no Solana anchor is required for `pass`: you get the signature's guarantee and not the anchoring's.

### Operational notes

- **Solana RPC trust.** The verifier fetches the anchor transaction's raw
  bytes and checks the transaction's own signature against TrueTake's pinned
  anchoring wallet (`src/trust-anchors/solana-wallets.ts`), then reads the
  batch root out of the signed bytes. An RPC endpoint therefore cannot
  invent an anchor. It is still trusted to say whether the transaction was
  finalized and succeeded, and when: pin a known-good endpoint via
  `--solana-rpc <url>` or compare several. See
  [spec §10.10](./spec/v1.md#1010-trust-model-and-operational-constraints).
- **Slow or unreachable Solana RPC.** Public endpoints are slow and
  inconsistent. Each request has a 30-second timeout and is retried (up to
  three attempts within 60 seconds), and at most 1 MiB of a response is
  read. If the endpoint still gives no answer, the `anchor:solana` check is
  reported as not checked (`skip`, with details of the form
  `not checked: <reason> — re-run or use another RPC endpoint`) and the
  verdict is `partial`: the bundle was not refuted, but it was not fully
  verified either. Re-run, or pass `--solana-rpc <url>`. An endpoint that
  answers "transaction not found" has answered, and that is a `fail`. So is
  an RPC URL that is not an `http:` or `https:` URL.
- **Anchor count.** A bundle or proof with more than 8 anchors is rejected
  (`fail`) before any anchor is verified or any request is made. Bundles
  issued by TrueTake carry three.
- **Payload size.** The CLI refuses bundle / disclosure files larger than
  10 MB to mitigate DoS against automated verification pipelines.

## Hosted UI

A self-hostable static verifier is published at [truetake.github.io/verify-aul/](https://truetake.github.io/verify-aul/). Drop a bundle file onto the page and read the report — no platform round-trip required.

## Trust model

The verifier trusts **only** what is pinned in `src/trust-anchors/` — TrueTake's ledger signing keys (`signing-keys.ts`), its Solana anchoring wallet (`solana-wallets.ts`) and the timestamping CAs (`*.pem`, pinned by SubjectKeyIdentifier SHA-256 in `fingerprints.ts`) — plus any keys or CA certificates the caller passes explicitly, and the Solana RPC endpoint the caller points it at. Nothing inside a bundle is trusted: not the keys it embeds, not the certificates inside its TSA tokens, not its own timestamps.

Rotation of a signing key or a CA is shipped as a patch release; consumers should pin exact versions (`3.0.0`, not `^3.0.0`) and review release notes on every bump.

## Spec

The bundle format is documented in [`spec/v1.md`](./spec/v1.md). Field-disclosure payloads are documented in [`spec/v1.md` §10](./spec/v1.md#10-field-disclosure-bundles-v1). JSON Schemas: [`spec/schema/bundle.v1.json`](./spec/schema/bundle.v1.json), [`spec/schema/disclosure.v1.json`](./spec/schema/disclosure.v1.json). Reference test vectors — including four disclosure vectors and a platform-parity fixture — live in [`spec/test-vectors/`](./spec/test-vectors/).

## Reproducible build

The hosted UI can be rebuilt from this repository and compared against the deployed artifact:

```bash
git checkout <tag>
npm ci
npm run build
npm run build:web
diff <(sort web/dist/MANIFEST.sha256) <(sort <downloaded-dist-dir>/MANIFEST.sha256)
```

Byte-identical diffs are unreliable across OS / filesystem / locale, so the build emits a per-file SHA-256 manifest (`web/dist/MANIFEST.sha256`, also shipped alongside the deployed Pages artifact at `/MANIFEST.sha256`) for comparison instead.

## License

[MIT](./LICENSE).

## Security

See [`SECURITY.md`](./SECURITY.md) for disclosure contact and threat-model notes.
