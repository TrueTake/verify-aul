# @truetake/verify-aul

Open-source verifier for TrueTake [Authorized Use Ledger](https://www.truetake.com) (AUL) bundles.

## What this verifies

A **verification bundle** is the evidence envelope for a single AUL event:

- Canonical event fields (who did what, when, with which artifact hashes) — Tier 2 bundles only.
- The ledger server's Ed25519 signature over the event hash.
- A Merkle inclusion proof tying the event to a batch root.
- RFC 3161 TSA tokens from two independent timestamping authorities (FreeTSA + DigiCert) over the batch root.
- A Solana memo transaction carrying the batch root.

This package runs the verification checks locally and returns a `pass` / `partial` / `fail` verdict.

### What `pass` means

**TrueTake issued this event, and it was anchored.** Specifically:

- the event hash was signed by a TrueTake ledger signing key **pinned in this package** (`src/trust-anchors/signing-keys.ts`) — not by a key the bundle supplies — and the bundle was timestamped while that key was valid;
- for a Tier 2 bundle, the event fields hash to that event hash;
- the hash is included in a Merkle root that every anchor in the bundle attests to, with each TSA token's signer chaining to a pinned CA.

The signature is what makes it TrueTake's. The anchors on their own only show that some hash existed at some time: anyone can have any hash timestamped. A bundle with no signature, or signed by any other key, is `fail` regardless of its anchors.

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

A bundle signed by a supplied key is not held to TrueTake's production anchoring wallet. From the library you can name that environment's wallet with `solanaAnchorWallets`; otherwise the report marks the Solana anchor `sender not checked`.

Keys supplied this way are trusted on your say-so: a bundle signed by one can `pass`. Never take them from the bundle you are verifying. The report marks which kind of key verified the signature (`pinned` or `caller-supplied`).

### Operational notes

- **Solana RPC trust.** The verifier fetches the anchor transaction's raw
  bytes and checks the transaction's own signature against TrueTake's pinned
  anchoring wallet (`src/trust-anchors/solana-wallets.ts`), then reads the
  batch root out of the signed bytes. An RPC endpoint therefore cannot
  invent an anchor. It is still trusted to say whether the transaction was
  finalized and succeeded, and when: pin a known-good endpoint via
  `--solana-rpc <url>` or compare several. See
  [spec §10.10](./spec/v1.md#1010-trust-model-and-operational-constraints).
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
