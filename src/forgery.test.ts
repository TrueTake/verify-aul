/**
 * Soundness regression tests: bundles TrueTake never issued must not verify.
 *
 * The claim under test is "`pass` (or `partial`) implies TrueTake issued the
 * event". Every case here builds a bundle for a synthetic event with keys and
 * anchors an outsider can produce, and runs it through the PRODUCTION entry
 * point — `verifyBundle` with no options, no testing overrides — because a
 * forgery that needs the verifier's cooperation proves nothing.
 *
 * Each test asserts which check failed, not only the verdict, so a case
 * cannot pass for an unrelated reason.
 *
 * Where a case needs real RFC 3161 tokens it borrows them from the reference
 * vectors (real FreeTSA + DigiCert tokens over a known root): anyone can ask
 * a public TSA to timestamp any hash, so "has a valid timestamp" is something
 * an attacker has too.
 */

import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import { verifyBundle } from './core.js';
import { SIGNING_KEYS } from './trust-anchors/signing-keys.js';
import { parsePemCert, verifyTsaToken } from './tsa.js';
import type { VerificationBundle, VerificationResult } from './types.js';
import { buildFixturesCa, signFixturesTimeStampToken } from '../spec/tools/fixtures-ca.js';
import {
  MOCK_FEE_PAYER,
  TRUETAKE_MAINNET_WALLET,
  asSigningKey,
  eventHashFor,
  mockSolanaAnchor,
  mockSolanaRpc,
  signBundle,
  singleLeafRoot,
  testKey,
  withFetch,
} from './__test-utils__/signed-bundles.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTORS_DIR = resolve(__dirname, '..', 'spec', 'test-vectors');

async function loadVector(filename: string): Promise<VerificationBundle> {
  return JSON.parse(await readFile(resolve(VECTORS_DIR, filename), 'utf-8')) as VerificationBundle;
}

/** A key the attacker generated. Nothing to do with TrueTake. */
const ATTACKER_KEY = await testKey('attacker');
/** Stands in for a genuine ledger key in the cases that need a validly signed bundle. */
const LEDGER_KEY = await testKey('ledger');

const FORGED_EVENT: Record<string, unknown> = {
  deal_id: 'forged-deal',
  event_type: 'ACCEPT_TERMS',
  actor_user_id: 'forged-user',
  actor_org_id: 'forged-org',
  actor_role: 'talent',
  timestamp: '2026-12-08T00:00:00.000Z',
  prev_event_hash: null,
  metadata: { note: 'synthetic event, never issued by any ledger' },
  artifact_references: [],
};
const FORGED_HASH = eventHashFor(FORGED_EVENT);
const FORGED_ROOT = singleLeafRoot(FORGED_HASH);

/**
 * The attacker's anchor: a real, validly signed transaction — signed by their
 * own wallet — carrying the forged root.
 */
const ATTACKER_TX = { memo: FORGED_ROOT };
const solana = (cluster: string) => mockSolanaAnchor(ATTACKER_TX, cluster);

/** The forged bundle's common body: a consistent hash, Merkle proof and anchor list. */
function forgedBody(cluster = 'mainnet-beta'): VerificationBundle {
  return {
    bundle_schema_version: 1,
    status: 'confirmed',
    event_hash: FORGED_HASH,
    merkle_proof: { leaf_index: 0, siblings: [], root: FORGED_ROOT },
    anchors: [solana(cluster)],
    partial_anchors_reason: [],
  };
}

/** An RPC that serves the attacker's transaction and reports it finalized. */
const COOPERATIVE_RPC = { tx: ATTACKER_TX };

function expectRejectedForSignature(result: VerificationResult): void {
  expect(result.verdict).toBe('fail');
  expect(result.checks).toContainEqual(
    expect.objectContaining({ check: 'server_signature', status: 'fail' }),
  );
}

// ---------------------------------------------------------------------------
// The signing key must be TrueTake's
// ---------------------------------------------------------------------------

describe('forgery: self-signed bundles', () => {
  it('rejects a Tier 2 bundle signed by, and embedding, an attacker key', async () => {
    const bundle = await signBundle({ ...forgedBody(), event: FORGED_EVENT }, ATTACKER_KEY, {
      embedKey: true,
    });
    const result = await withFetch(mockSolanaRpc(COOPERATIVE_RPC), () => verifyBundle(bundle));
    expectRejectedForSignature(result);
    // Everything else about the forgery is internally consistent — except
    // that the anchor was not sent by TrueTake's wallet.
    expect(result.checks.filter((c) => c.status === 'fail').map((c) => c.check)).toEqual([
      'server_signature',
      'anchor:solana',
    ]);
  });

  it('cannot pass the Solana anchor by naming the TrueTake wallet as sender', async () => {
    // The transaction puts TrueTake's address in the fee-payer slot, and the
    // RPC goes along with it. The attacker does not hold that wallet's key,
    // so the transaction's signature cannot verify.
    const lie = { memo: FORGED_ROOT, claimFeePayer: TRUETAKE_MAINNET_WALLET };
    const bundle = await signBundle(
      { ...forgedBody(), anchors: [mockSolanaAnchor(lie)], event: FORGED_EVENT },
      ATTACKER_KEY,
      { embedKey: true },
    );
    const result = await withFetch(mockSolanaRpc({ tx: lie }), () => verifyBundle(bundle));
    expect(result.checks).toContainEqual(
      expect.objectContaining({
        check: 'anchor:solana',
        status: 'fail',
        details: expect.stringContaining('signature is not valid for its fee payer'),
      }),
    );
  });

  it('also fails the Solana anchor when the memo was not sent by TrueTake', async () => {
    // An honest RPC reports the real sender: the attacker's own wallet.
    const bundle = await signBundle({ ...forgedBody(), event: FORGED_EVENT }, ATTACKER_KEY, {
      embedKey: true,
    });
    const result = await withFetch(mockSolanaRpc(COOPERATIVE_RPC), () => verifyBundle(bundle));
    expect(result.checks).toContainEqual(
      expect.objectContaining({
        check: 'anchor:solana',
        status: 'fail',
        details: expect.stringContaining('not a trusted anchoring wallet'),
      }),
    );
  });

  it('rejects the same forgery on devnet', async () => {
    const bundle = await signBundle({ ...forgedBody('devnet'), event: FORGED_EVENT }, ATTACKER_KEY, {
      embedKey: true,
    });
    const result = await withFetch(mockSolanaRpc(COOPERATIVE_RPC), () => verifyBundle(bundle));
    expectRejectedForSignature(result);
  });

  it('rejects a self-signed bundle carrying REAL public-TSA tokens (zero mocks)', async () => {
    // tier2-pass has genuine FreeTSA + DigiCert tokens over its root. Re-sign
    // its event hash with the attacker key: valid timestamps, valid Merkle
    // proof, valid signature — by nobody.
    const bundle = await signBundle(await loadVector('tier2-pass.json'), ATTACKER_KEY, {
      embedKey: true,
    });
    const result = await verifyBundle(bundle);
    expectRejectedForSignature(result);
    expect(result.checks).toContainEqual(
      expect.objectContaining({ check: 'anchor:tsa_digicert', status: 'pass' }),
    );
  });

  it('rejects an attacker signature that names a pinned TrueTake key id', async () => {
    const [pinnedId, pinned] = Object.entries(SIGNING_KEYS)[0]!;
    const signed = await signBundle({ ...forgedBody(), event: FORGED_EVENT }, ATTACKER_KEY);
    const result = await withFetch(mockSolanaRpc(COOPERATIVE_RPC), () =>
      verifyBundle({
        ...signed,
        signing_key_id: pinnedId,
        // Embedding the real key alongside is no help either.
        signing_keys: [
          { fingerprint: pinnedId, public_key_base64url: pinned.publicKeyBase64Url, status: 'active' },
        ],
      }),
    );
    expectRejectedForSignature(result);
  });

  it('rejects a pinned key id whose embedded bytes are swapped for the attacker key', async () => {
    const [pinnedId] = Object.entries(SIGNING_KEYS)[0]!;
    const signed = await signBundle({ ...forgedBody(), event: FORGED_EVENT }, ATTACKER_KEY);
    const result = await withFetch(mockSolanaRpc(COOPERATIVE_RPC), () =>
      verifyBundle({
        ...signed,
        signing_key_id: pinnedId,
        signing_keys: [
          {
            fingerprint: pinnedId,
            public_key_base64url: ATTACKER_KEY.publicKeyBase64Url,
            status: 'active',
          },
        ],
      }),
    );
    expectRejectedForSignature(result);
  });
});

// ---------------------------------------------------------------------------
// The signature is mandatory
// ---------------------------------------------------------------------------

describe('forgery: stripped signatures', () => {
  it('rejects an event with every signature field stripped', async () => {
    const bundle = { ...forgedBody(), event: FORGED_EVENT };
    const result = await withFetch(mockSolanaRpc(COOPERATIVE_RPC), () => verifyBundle(bundle));
    expectRejectedForSignature(result);
  });

  it('rejects an event with signing_keys present but server_signature stripped', async () => {
    const signed = await signBundle({ ...forgedBody(), event: FORGED_EVENT }, ATTACKER_KEY, {
      embedKey: true,
    });
    delete signed.server_signature;
    const result = await withFetch(mockSolanaRpc(COOPERATIVE_RPC), () => verifyBundle(signed));
    expectRejectedForSignature(result);
  });

  it('rejects a Tier 1 proof with event and signature stripped', async () => {
    const result = await withFetch(mockSolanaRpc(COOPERATIVE_RPC), () => verifyBundle(forgedBody()));
    expectRejectedForSignature(result);
  });

  it('rejects an unsigned Tier 1 proof carrying REAL public-TSA tokens (zero mocks)', async () => {
    const result = await verifyBundle(await loadVector('fail-missing-signature.json'));
    expectRejectedForSignature(result);
    expect(result.checks.filter((c) => c.status === 'fail').map((c) => c.check)).toEqual([
      'server_signature',
    ]);
  });

  it('never returns partial for an unsigned pending bundle', async () => {
    const result = await verifyBundle({
      bundle_schema_version: 1,
      status: 'pending',
      event_hash: FORGED_HASH,
      event: FORGED_EVENT,
    });
    expectRejectedForSignature(result);
  });

  it('never returns partial for an unsigned bundle that declares failed providers', async () => {
    const bundle = { ...forgedBody(), status: 'partial' as const, partial_anchors_reason: ['tsa_freetsa'] };
    const result = await withFetch(mockSolanaRpc(COOPERATIVE_RPC), () => verifyBundle(bundle));
    expectRejectedForSignature(result);
  });
});

// ---------------------------------------------------------------------------
// A TSA anchor must come from a pinned TSA
// ---------------------------------------------------------------------------

/** The same token with one 0x00 byte appended after its DER, re-encoded. */
function withTrailingByte(tokenBase64: string): string {
  return Buffer.concat([Buffer.from(tokenBase64, 'base64'), Buffer.from([0])]).toString('base64');
}

describe('forgery: timestamp tokens from a self-made CA', () => {
  // The bundle is validly signed (LEDGER_KEY is opted in), so the TSA anchor
  // is the only thing that can fail.
  const trusted = { signingKeys: [asSigningKey(LEDGER_KEY)] };

  async function bundleWithSelfMadeToken() {
    const ca = await buildFixturesCa();
    const token = await signFixturesTimeStampToken(ca, FORGED_ROOT);
    const bundle = await signBundle(
      {
        ...forgedBody(),
        anchors: [
          {
            type: 'tsa_digicert' as const,
            token: token.tokenBase64Der,
            external_timestamp: token.genTime.toISOString(),
          },
        ],
      },
      LEDGER_KEY,
    );
    return { bundle, ca };
  }

  it('rejects a well-formed token whose CA is not a trust anchor', async () => {
    const { bundle } = await bundleWithSelfMadeToken();
    const result = await verifyBundle(bundle, trusted);
    expect(result.verdict).toBe('fail');
    const anchor = result.checks.find((c) => c.check === 'anchor:tsa_digicert');
    expect(anchor?.status).toBe('fail');
    expect(anchor?.details).toMatch(/certificate/i);
    expect(result.checks.filter((c) => c.status === 'fail').map((c) => c.check)).toEqual([
      'anchor:tsa_digicert',
    ]);
  });

  it('the same token verifies once its CA is explicitly supplied (it is otherwise well-formed)', async () => {
    const { bundle, ca } = await bundleWithSelfMadeToken();
    const result = await verifyBundle(bundle, {
      ...trusted,
      trustAnchors: [parsePemCert(ca.caCertPem)],
    });
    expect(result.verdict).toBe('pass');
    const anchor = result.checks.find((c) => c.check === 'anchor:tsa_digicert');
    expect(anchor?.status).toBe('pass');
    expect(anchor?.details).toContain('ca=caller-supplied');
  });

  it('a caller-supplied CA verifies the token under the other TSA label too, and says so', async () => {
    const { bundle: original, ca } = await bundleWithSelfMadeToken();
    const bundle = {
      ...original,
      anchors: original.anchors!.map((a) => ({ ...a, type: 'tsa_freetsa' as const })),
    };
    const result = await verifyBundle(bundle, {
      ...trusted,
      trustAnchors: [parsePemCert(ca.caCertPem)],
    });
    expect(result.verdict).toBe('pass');
    expect(result.checks.find((c) => c.check === 'anchor:tsa_freetsa')?.details).toContain(
      'ca=caller-supplied',
    );
  });

  it('one token under both TSA labels fails, even when the second copy is encoded differently', async () => {
    const { bundle: original, ca } = await bundleWithSelfMadeToken();
    const first = original.anchors![0]! as { type: 'tsa_digicert'; token: string; external_timestamp: string };
    const bundle = {
      ...original,
      anchors: [
        { ...first, type: 'tsa_freetsa' as const },
        { ...first, token: withTrailingByte(first.token) },
      ],
    };
    const result = await verifyBundle(bundle, {
      ...trusted,
      trustAnchors: [parsePemCert(ca.caCertPem)],
    });
    expect(result.verdict).toBe('fail');
    expect(result.checks.find((c) => c.check === 'anchor:tsa_freetsa')?.status).toBe('pass');
    const second = result.checks.find((c) => c.check === 'anchor:tsa_digicert');
    expect(second?.status).toBe('fail');
    expect(second?.details).toContain('one token cannot come from two timestamping authorities');
  });

  it('identifies a token by its signed TSTInfo, not by its encoding', async () => {
    const ca = await buildFixturesCa();
    const token = await signFixturesTimeStampToken(ca, FORGED_ROOT);
    // Minting is deterministic, so a second token needs different content.
    const other = await signFixturesTimeStampToken(ca, 'ab'.repeat(32));
    const anchors = [parsePemCert(ca.caCertPem)];

    const a = await verifyTsaToken(token.tokenBase64Der, FORGED_ROOT, anchors);
    const b = await verifyTsaToken(withTrailingByte(token.tokenBase64Der), FORGED_ROOT, anchors);
    const c = await verifyTsaToken(other.tokenBase64Der, 'ab'.repeat(32), anchors);

    expect(a.verified).toBe(true);
    expect(b.verified).toBe(true);
    expect(a.tstInfoSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(b.tstInfoSha256).toBe(a.tstInfoSha256);
    expect(c.tstInfoSha256).not.toBe(a.tstInfoSha256);
  });

  it('a token whose signed TSTInfo was altered fails the signature check', async () => {
    const ca = await buildFixturesCa();
    const token = await signFixturesTimeStampToken(ca, FORGED_ROOT);
    const der = Buffer.from(token.tokenBase64Der, 'base64');
    // Change one digit of the GeneralizedTime genTime (tag 0x18) inside the
    // TSTInfo: outside the messageImprint, so only the signature can catch it.
    const genTimeAt = der.findIndex(
      (byte, i) => byte === 0x18 && der[i + 1]! >= 15 && der[i + 1]! < 30 && der[i + 1 + der[i + 1]!] === 0x5a,
    );
    expect(genTimeAt).toBeGreaterThan(0);
    const digitAt = genTimeAt + 2 + 3; // a year digit
    der[digitAt] = der[digitAt] === 0x30 ? 0x31 : 0x30;

    const result = await verifyTsaToken(der.toString('base64'), FORGED_ROOT, [
      parsePemCert(ca.caCertPem),
    ]);
    expect(result.verified).toBe(false);
    expect(result.error).toMatch(/CMS signature verification failed/);
  });

  it('a self-made token cannot backdate a bundle into a retired key window', async () => {
    // The self-made TSA claims genTime 2026-04-17, inside the retired key's
    // window. If its time were believed, a leaked retired key could sign
    // new events forever.
    const { bundle } = await bundleWithSelfMadeToken();
    const result = await verifyBundle(bundle, {
      signingKeys: [
        asSigningKey(LEDGER_KEY, {
          notBefore: '2026-01-01T00:00:00.000Z',
          notAfter: '2026-06-01T00:00:00.000Z',
        }),
      ],
    });
    expect(result.verdict).toBe('fail');
    expect(result.checks).toContainEqual(
      expect.objectContaining({ check: 'signing_key_validity', status: 'fail' }),
    );
  });
});

// ---------------------------------------------------------------------------
// The anchoring must be the issuer's, not just the signature
// ---------------------------------------------------------------------------

describe('forgery: genuine signature, attacker-made anchoring', () => {
  // The server signature covers the event hash and nothing else. Someone
  // holding a GENUINE signed bundle can therefore keep the signature and
  // replace everything around it: a single-leaf Merkle proof they computed
  // themselves, a fresh token from a public TSA over that root, and no Solana
  // anchor at all. Every check on such a bundle passes.
  //
  // tier1-pass is exactly that shape — a single-leaf proof with real FreeTSA
  // and DigiCert tokens over its root, no Solana anchor — so re-signed by
  // LEDGER_KEY it stands in for the re-anchored bundle.
  //
  // A production key cannot sign in tests, so the ledger is modelled the way
  // a non-production ledger is: its key supplied by the caller, its anchoring
  // wallet named through `solanaAnchorWallets`. That is the same rule the
  // pinned keys and pinned wallet get.
  const reAnchored = async () => signBundle(await loadVector('tier1-pass.json'), LEDGER_KEY);
  const ledger = (wallet: string) => ({
    signingKeys: [asSigningKey(LEDGER_KEY)],
    solanaAnchorWallets: [wallet],
  });

  it('is partial, never pass: nothing ties the anchoring to the ledger', async () => {
    const result = await verifyBundle(await reAnchored(), ledger(TRUETAKE_MAINNET_WALLET));
    expect(result.verdict).toBe('partial');
    // Not a failure of any check — which is the point: every check passes.
    expect(result.checks.filter((c) => c.status === 'fail')).toEqual([]);
    expect(result.checks).toContainEqual(
      expect.objectContaining({ check: 'server_signature', status: 'pass' }),
    );
    expect(result.checks).toContainEqual(
      expect.objectContaining({ check: 'anchor:tsa_freetsa', status: 'pass' }),
    );
    expect(result.checks).toContainEqual(
      expect.objectContaining({
        check: 'issuer_anchor',
        status: 'skip',
        details: expect.stringContaining("not tied to the ledger's anchoring wallet"),
      }),
    );
  });

  it('an unreachable RPC does not turn it into a pass', async () => {
    // The attacker names a Solana transaction — any 64-byte signature will
    // do — and the verifier's endpoint happens to be down (or is one the
    // attacker talked the user into). "Not checked" must never count as
    // anchored: the verdict is the same `partial` as with no Solana anchor.
    const bundle = await reAnchored();
    bundle.anchors = [...bundle.anchors!, mockSolanaAnchor({ memo: bundle.merkle_proof!.root })];
    for (const step of ['http-503', 'network-error', 'http-403'] as const) {
      const result = await withFetch(mockSolanaRpc({ sequence: [step] }), () =>
        verifyBundle(bundle, ledger(TRUETAKE_MAINNET_WALLET)),
      );
      expect(result.verdict, step).toBe('partial');
      expect(result.checks).toContainEqual(
        expect.objectContaining({ check: 'anchor:solana', status: 'skip' }),
      );
    }
  });

  it('an unreachable RPC does not turn it into a pass when no wallets are named either', async () => {
    // The one path with no issuer-anchor requirement. An outage must not be
    // the thing that lets a bundle through with its Solana anchor unseen.
    const bundle = await reAnchored();
    bundle.anchors = [...bundle.anchors!, mockSolanaAnchor({ memo: bundle.merkle_proof!.root })];
    const result = await withFetch(mockSolanaRpc({ sequence: ['http-503'] }), () =>
      verifyBundle(bundle, { signingKeys: [asSigningKey(LEDGER_KEY)] }),
    );
    expect(result.verdict).toBe('partial');
  });

  it('an invented Solana signature fails: "not found" is an answer', async () => {
    const bundle = await reAnchored();
    bundle.anchors = [...bundle.anchors!, mockSolanaAnchor({ memo: bundle.merkle_proof!.root })];
    const result = await withFetch(mockSolanaRpc({ tx: null }), () =>
      verifyBundle(bundle, ledger(TRUETAKE_MAINNET_WALLET)),
    );
    expect(result.verdict).toBe('fail');
    expect(result.checks).toContainEqual(
      expect.objectContaining({
        check: 'anchor:solana',
        status: 'fail',
        details: expect.stringContaining('transaction not found'),
      }),
    );
  });

  it('fails if the attacker adds a Solana anchor from their own wallet', async () => {
    const bundle = await reAnchored();
    const tx = { memo: bundle.merkle_proof!.root };
    bundle.anchors = [...bundle.anchors!, mockSolanaAnchor(tx)];
    const result = await withFetch(mockSolanaRpc({ tx }), () =>
      verifyBundle(bundle, ledger(TRUETAKE_MAINNET_WALLET)),
    );
    expect(result.verdict).toBe('fail');
    expect(result.checks.filter((c) => c.status === 'fail')).toEqual([
      expect.objectContaining({
        check: 'anchor:solana',
        details: expect.stringContaining('not a trusted anchoring wallet'),
      }),
    ]);
  });

  it('cannot get there by naming the ledger wallet as fee payer either', async () => {
    const bundle = await reAnchored();
    const tx = { memo: bundle.merkle_proof!.root, claimFeePayer: TRUETAKE_MAINNET_WALLET };
    bundle.anchors = [...bundle.anchors!, mockSolanaAnchor(tx)];
    const result = await withFetch(mockSolanaRpc({ tx }), () =>
      verifyBundle(bundle, ledger(TRUETAKE_MAINNET_WALLET)),
    );
    expect(result.verdict).toBe('fail');
    expect(result.checks).toContainEqual(
      expect.objectContaining({
        check: 'anchor:solana',
        status: 'fail',
        details: expect.stringContaining('signature is not valid for its fee payer'),
      }),
    );
  });

  it('the same bundle passes once the ledger wallet really anchored its root', async () => {
    // Here the mock wallet IS the ledger's anchoring wallet.
    const bundle = await reAnchored();
    const tx = { memo: bundle.merkle_proof!.root };
    bundle.anchors = [...bundle.anchors!, mockSolanaAnchor(tx)];
    const result = await withFetch(mockSolanaRpc({ tx }), () =>
      verifyBundle(bundle, ledger(MOCK_FEE_PAYER)),
    );
    expect(result.verdict).toBe('pass');
    expect(result.checks.map((c) => c.check)).not.toContain('issuer_anchor');
    expect(result.checks).toContainEqual(
      expect.objectContaining({
        check: 'anchor:solana',
        status: 'pass',
        details: expect.stringContaining('trusted anchoring wallet'),
      }),
    );
  });

  it('with the production trust set, the re-anchored bundle is not even partial', async () => {
    // No options: LEDGER_KEY is not pinned, so this fails on the signature.
    expectRejectedForSignature(await verifyBundle(await reAnchored()));
  });
});

// ---------------------------------------------------------------------------
// A retired key cannot sign new events
// ---------------------------------------------------------------------------

describe('forgery: leaked retired key', () => {
  it('rejects a fresh event signed by a retired key and timestamped after retirement', async () => {
    // Real tokens (genTime 2026-04-17) over the vector's root; the key was
    // retired on 2026-01-01.
    const bundle = await signBundle(await loadVector('tier1-pass.json'), LEDGER_KEY);
    const result = await verifyBundle(bundle, {
      signingKeys: [
        asSigningKey(LEDGER_KEY, {
          notBefore: '2025-01-01T00:00:00.000Z',
          notAfter: '2026-01-01T00:00:00.000Z',
        }),
      ],
    });
    expect(result.verdict).toBe('fail');
    expect(result.checks.filter((c) => c.status === 'fail').map((c) => c.check)).toEqual([
      'signing_key_validity',
    ]);
  });
});
