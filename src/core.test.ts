/**
 * verifyBundle integration tests.
 *
 * Covers the check sequence and the verdict truth table: schema version,
 * canonical recompute, the mandatory server signature against a trusted key,
 * the signing-key validity window, Merkle inclusion, Solana anchors (mocked
 * fetch), partial and pending bundles.
 *
 * Bundles here are signed by a throwaway test key that is opted in through
 * `VerifyOptions.signingKeys`. Forgery attempts — bundles TrueTake never
 * issued — live in `forgery.test.ts`. TSA token parsing is in `tsa.test.ts`.
 * Real Solana devnet fetch is gated behind SOLANA_DEVNET_INTEGRATION.
 */

import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, vi, afterEach } from 'vitest';

import { formatText } from './cli/report.js';
import { buildResult, verifyBundle } from './core.js';
import { parseInstant, resolvePinnedSigningKeys, signingKeyId } from './signing-keys.js';
import { SIGNING_KEYS, type PinnedSigningKey } from './trust-anchors/signing-keys.js';
import type { Check, VerificationBundle, VerifyOptions } from './types.js';
import {
  asSigningKey,
  eventHashFor,
  MOCK_FEE_PAYER,
  mockSolanaAnchor,
  mockSolanaRpc,
  solanaRpcResult,
  signBundle,
  singleLeafRoot,
  testKey,
  withFetch,
} from './__test-utils__/signed-bundles.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTORS_DIR = resolve(__dirname, '..', 'spec', 'test-vectors');

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const TEST_EVENT: Record<string, unknown> = {
  deal_id: 'deal-123',
  event_type: 'ACCEPT_TERMS',
  actor_user_id: 'user-456',
  actor_org_id: 'org-789',
  actor_role: 'talent',
  timestamp: '2026-04-15T10:00:00.000Z',
  prev_event_hash: null,
  metadata: { fromStatus: 'negotiating', toStatus: 'pending_contract' },
  artifact_references: [],
};
const TEST_EVENT_HASH = eventHashFor(TEST_EVENT);
const TEST_SINGLE_LEAF_ROOT = singleLeafRoot(TEST_EVENT_HASH);

// Two-event batch: [EH1='aaa...', EH2='bbb...'], EH1 at index 0
const EH1 = 'a'.repeat(64);
const TWO_LEAF_ROOT = '03938e2c8f758e6cae443d499b41c899c373eb0c0198bae61796a069f2b05904';
const EH2_LEAF_HASH = '4f16119d36ccd0da91102f57692d73934fd0ad2494280df88449accedbbfb7ea';

/** The key the tests treat as the ledger's signing key. */
const LEDGER_KEY = await testKey('ledger');
/** A second key the tests also trust, to exercise key selection. */
const OTHER_KEY = await testKey('other');

/** Options that trust LEDGER_KEY (and OTHER_KEY), with no validity window. */
const TRUSTED: VerifyOptions = {
  signingKeys: [asSigningKey(LEDGER_KEY), asSigningKey(OTHER_KEY)],
};

/** Names the mock transaction whose memo is the single-leaf root. */
const SOLANA_ANCHOR = mockSolanaAnchor({ memo: TEST_SINGLE_LEAF_ROOT });

/** Factory: signed Tier 1 bundle with a single-leaf Merkle tree for TEST_EVENT_HASH. */
async function makeTier1Bundle(overrides?: Partial<VerificationBundle>): Promise<VerificationBundle> {
  const signed = await signBundle(
    {
      bundle_schema_version: 1,
      status: 'confirmed',
      event_hash: TEST_EVENT_HASH,
      merkle_proof: { leaf_index: 0, siblings: [], root: TEST_SINGLE_LEAF_ROOT },
      anchors: [SOLANA_ANCHOR],
      partial_anchors_reason: [],
    },
    LEDGER_KEY,
  );
  return { ...signed, ...overrides };
}

/** Factory: signed Tier 2 bundle (canonical event + embedded signing_keys). */
async function makeTier2Bundle(overrides?: Partial<VerificationBundle>): Promise<VerificationBundle> {
  const signed = await signBundle(
    {
      bundle_schema_version: 1,
      status: 'confirmed',
      event_hash: TEST_EVENT_HASH,
      event: TEST_EVENT,
      merkle_proof: { leaf_index: 0, siblings: [], root: TEST_SINGLE_LEAF_ROOT },
      anchors: [SOLANA_ANCHOR],
      partial_anchors_reason: [],
    },
    LEDGER_KEY,
    { embedKey: true },
  );
  return { ...signed, ...overrides };
}

const ROOT_MEMO_TX = { tx: { memo: TEST_SINGLE_LEAF_ROOT } };

function run(
  bundle: VerificationBundle,
  fetchMock: ReturnType<typeof mockSolanaRpc>,
  opts: VerifyOptions = TRUSTED,
) {
  return withFetch(fetchMock, () => verifyBundle(bundle, opts));
}

function checkOf(result: Awaited<ReturnType<typeof verifyBundle>>, name: string) {
  return result.checks.find((c) => c.check === name);
}

async function loadVector(filename: string): Promise<VerificationBundle> {
  return JSON.parse(await readFile(resolve(VECTORS_DIR, filename), 'utf-8')) as VerificationBundle;
}

afterEach(() => {
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// bundle_schema_version
// ---------------------------------------------------------------------------

describe('bundle_schema_version', () => {
  it('fails with unsupported version', async () => {
    const bundle: VerificationBundle = {
      bundle_schema_version: 99,
      status: 'confirmed',
      event_hash: TEST_EVENT_HASH,
    };
    const result = await verifyBundle(bundle);
    expect(result.verdict).toBe('fail');
    const versionCheck = checkOf(result, 'bundle_schema_version');
    expect(versionCheck?.status).toBe('fail');
    expect(versionCheck?.details).toContain('unsupported bundle version: 99');
  });

  it('passes for version 1', async () => {
    const result = await run(await makeTier1Bundle(), mockSolanaRpc(ROOT_MEMO_TX));
    expect(checkOf(result, 'bundle_schema_version')?.status).toBe('pass');
  });
});

// ---------------------------------------------------------------------------
// Tier 1 (no event)
// ---------------------------------------------------------------------------

describe('Tier 1 bundle (no event field)', () => {
  it('passes when signed by a trusted key, with Merkle inclusion and a Solana memo', async () => {
    const result = await run(await makeTier1Bundle(), mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.verdict).toBe('pass');
    // Tier 1 skips only the canonical recompute. The signature is mandatory.
    expect(result.checks.map((c) => c.check)).not.toContain('canonical_recompute');
    expect(checkOf(result, 'server_signature')).toMatchObject({
      status: 'pass',
      details: `key=${LEDGER_KEY.keyId} (caller-supplied)`,
    });
  });

  it('fails when the signature is absent', async () => {
    const bundle = await makeTier1Bundle();
    delete bundle.server_signature;
    delete bundle.signing_key_id;
    const result = await run(bundle, mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'server_signature')).toMatchObject({ status: 'fail' });
    expect(checkOf(result, 'server_signature')?.details).toContain('not signed');
  });

  it('records the rpc_endpoint_used', async () => {
    const result = await run(await makeTier1Bundle(), mockSolanaRpc(ROOT_MEMO_TX), {
      ...TRUSTED,
      solanaRpcUrl: 'https://custom-rpc.example.com',
    });
    expect(result.rpc_endpoint_used).toBe('https://custom-rpc.example.com');
  });
});

// ---------------------------------------------------------------------------
// Tier 2 (event + signature)
// ---------------------------------------------------------------------------

describe('Tier 2 bundle (has event + server_signature)', () => {
  it('passes with valid canonical hash and Ed25519 signature', async () => {
    const result = await run(await makeTier2Bundle(), mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.verdict).toBe('pass');
    expect(checkOf(result, 'canonical_recompute')?.status).toBe('pass');
    expect(checkOf(result, 'server_signature')?.status).toBe('pass');
    expect(checkOf(result, 'signing_key_validity')?.status).toBe('pass');
  });

  it('fails on tampered event hash (canonical recompute mismatch)', async () => {
    const result = await run(
      await makeTier2Bundle({ event_hash: 'f'.repeat(64) }),
      mockSolanaRpc({ tx: null }),
    );
    expect(result.verdict).toBe('fail');
    const canonCheck = checkOf(result, 'canonical_recompute');
    expect(canonCheck?.status).toBe('fail');
    expect(canonCheck?.details).toContain('hash mismatch');
  });

  it('fails with a bad Ed25519 signature', async () => {
    const result = await run(
      await makeTier2Bundle({ server_signature: 'b'.repeat(128) }),
      mockSolanaRpc(ROOT_MEMO_TX),
    );
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'server_signature')?.status).toBe('fail');
  });
});

// ---------------------------------------------------------------------------
// server_signature — key selection and trust
// ---------------------------------------------------------------------------

describe('server_signature', () => {
  it('fails when signing_key_id names no trusted key', async () => {
    const result = await run(
      await makeTier2Bundle({ signing_key_id: 'nonexistent-key1' }),
      mockSolanaRpc(ROOT_MEMO_TX),
    );
    expect(result.verdict).toBe('fail');
    const sigCheck = checkOf(result, 'server_signature');
    expect(sigCheck?.status).toBe('fail');
    expect(sigCheck?.details).toContain('nonexistent-key1');
    expect(sigCheck?.details).toContain('not a trusted');
  });

  it('fails when the caller has not opted the key in (production trust set)', async () => {
    const bundle = await makeTier2Bundle();
    const result = await withFetch(mockSolanaRpc(ROOT_MEMO_TX), () => verifyBundle(bundle));
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'server_signature')?.status).toBe('fail');
  });

  it('verifies against the trusted key bytes, not the key the bundle embeds', async () => {
    // Signed by OTHER_KEY but claiming LEDGER_KEY's id: the id selects
    // LEDGER_KEY's trusted bytes, under which the signature is invalid.
    const signedByOther = await signBundle(await makeTier1Bundle(), OTHER_KEY);
    const result = await run(
      { ...signedByOther, signing_key_id: LEDGER_KEY.keyId },
      mockSolanaRpc(ROOT_MEMO_TX),
    );
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'server_signature')?.details).toContain('signature verification failed');
  });

  it('fails when the embedded key for a trusted id has different bytes', async () => {
    const bundle = await makeTier2Bundle({
      signing_keys: [
        {
          fingerprint: LEDGER_KEY.keyId,
          public_key_base64url: OTHER_KEY.publicKeyBase64Url,
          status: 'active',
        },
      ],
    });
    const result = await run(bundle, mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'server_signature')?.details).toContain('does not match the trusted key');
  });

  it('ignores embedded keys with other ids', async () => {
    const bundle = await makeTier2Bundle();
    bundle.signing_keys!.push({
      fingerprint: 'someOtherKey0001',
      public_key_base64url: 'not-even-a-key',
      status: 'retired',
    });
    const result = await run(bundle, mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.verdict).toBe('pass');
  });

  it.each([
    ['uppercase hex signature', { server_signature: 'B'.repeat(128) }],
    ['short signature', { server_signature: 'ab' }],
    ['non-string signature', { server_signature: 42 as unknown as string }],
    ['non-string key id', { signing_key_id: 7 as unknown as string }],
    ['malformed event_hash', { event_hash: 'not-hex' }],
    ['signing_keys not an array', { signing_keys: {} as unknown as [] }],
  ])('fails (does not throw) on %s', async (_label, overrides) => {
    const result = await run(await makeTier1Bundle(overrides), mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'server_signature')?.status).toBe('fail');
  });

  it('throws on a malformed caller-supplied key (caller error, not a verdict)', async () => {
    await expect(
      verifyBundle(await makeTier1Bundle(), { signingKeys: [{ publicKeyBase64Url: 'AAAA' }] }),
    ).rejects.toThrow(/Ed25519 public key/);
  });
});

// ---------------------------------------------------------------------------
// Pinned signing keys
// ---------------------------------------------------------------------------

describe('pinned signing keys', () => {
  it('the production pin set is self-consistent (ids derive from key bytes)', () => {
    const resolved = resolvePinnedSigningKeys(SIGNING_KEYS);
    expect(resolved.size).toBe(Object.keys(SIGNING_KEYS).length);
    expect(resolved.size).toBeGreaterThan(0);
    for (const [keyId, key] of resolved) {
      expect(signingKeyId(key.publicKey)).toBe(keyId);
      expect(key.source).toBe('pinned');
    }
  });

  it('aborts when a pinned key id does not match its key bytes', () => {
    expect(() =>
      resolvePinnedSigningKeys({
        [LEDGER_KEY.keyId]: {
          publicKeyBase64Url: OTHER_KEY.publicKeyBase64Url,
          notBefore: '2026-01-01T00:00:00.000Z',
          notAfter: null,
        },
      }),
    ).toThrow(/SIGNING KEY PIN MISMATCH/);
  });

  it('aborts on a malformed pinned key or window', () => {
    expect(() =>
      resolvePinnedSigningKeys({
        x: { publicKeyBase64Url: 'short', notBefore: '2026-01-01T00:00:00.000Z', notAfter: null },
      }),
    ).toThrow();
    expect(() =>
      resolvePinnedSigningKeys({
        [LEDGER_KEY.keyId]: {
          publicKeyBase64Url: LEDGER_KEY.publicKeyBase64Url,
          notBefore: '2026-06-01T00:00:00.000Z',
          notAfter: '2026-01-01T00:00:00.000Z',
        },
      }),
    ).toThrow(/notAfter is earlier/);
  });

  it('a caller-supplied key cannot displace a pinned key with the same id', async () => {
    // Same key bytes ⇒ same id; the caller tries to widen the window away.
    const [pinnedId, pinned] = Object.entries(SIGNING_KEYS)[0]!;
    const bundle = await makeTier1Bundle({ signing_key_id: pinnedId });
    const result = await run(bundle, mockSolanaRpc(ROOT_MEMO_TX), {
      signingKeys: [{ publicKeyBase64Url: pinned.publicKeyBase64Url }],
    });
    // Not signed by the production key, so it fails — against the pinned entry.
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'server_signature')?.details).toContain('signature verification failed');
  });
});

// ---------------------------------------------------------------------------
// Signing-key window parsing — strict RFC 3339, the same on every machine
// ---------------------------------------------------------------------------

describe('signing-key window parsing', () => {
  it.each([
    ['Z', '2026-01-01T00:00:00Z', Date.UTC(2026, 0, 1)],
    ['fractional seconds', '2026-01-01T00:00:00.250Z', Date.UTC(2026, 0, 1) + 250],
    ['a positive offset', '2026-01-01T02:00:00+02:00', Date.UTC(2026, 0, 1)],
    ['a negative offset', '2025-12-31T19:00:00-05:00', Date.UTC(2026, 0, 1)],
    ['a leap day', '2028-02-29T00:00:00Z', Date.UTC(2028, 1, 29)],
  ])('accepts an instant with %s', (_label, text, expected) => {
    expect(parseInstant(text, 'x')).toBe(expected);
  });

  it.each([
    ['no timezone (would be read in the local zone)', '2026-01-01T00:00:00'],
    ['a date only', '2026-01-01'],
    ['a space instead of T', '2026-01-01 00:00:00Z'],
    ['an offset without a colon', '2026-01-01T00:00:00+0200'],
    ['a lowercase z', '2026-01-01T00:00:00z'],
    ['a non-ISO date', 'Jan 1, 2026 00:00:00 GMT'],
    ['a word', 'yesterday'],
    ['an empty string', ''],
    ['a day that does not exist', '2026-02-30T00:00:00Z'],
    ['month 13', '2026-13-01T00:00:00Z'],
    ['hour 24', '2026-01-01T24:00:00Z'],
    ['a number', 1767225600000],
    ['null', null],
  ])('rejects %s', (_label, value) => {
    expect(() => parseInstant(value, 'the window')).toThrow(/the window is not an RFC 3339 instant/);
  });

  it('a caller-supplied key with a malformed window is a caller error', async () => {
    for (const window of [{ notBefore: '2026-01-01T00:00:00' }, { notAfter: 'yesterday' }]) {
      await expect(
        verifyBundle(await makeTier1Bundle(), { signingKeys: [asSigningKey(LEDGER_KEY, window)] }),
      ).rejects.toThrow(/RFC 3339 instant/);
    }
  });

  it('treats a null notBefore on a caller-supplied key as absent, like a null notAfter', async () => {
    const result = await run(await makeTier1Bundle(), mockSolanaRpc(ROOT_MEMO_TX), {
      signingKeys: [asSigningKey(LEDGER_KEY, { notBefore: null, notAfter: null })],
    });
    expect(result.verdict).toBe('pass');
    expect(checkOf(result, 'signing_key_validity')?.details).toContain('no validity window');
  });

  it('a pinned key still has to state notBefore', () => {
    expect(() =>
      resolvePinnedSigningKeys({
        [LEDGER_KEY.keyId]: {
          publicKeyBase64Url: LEDGER_KEY.publicKeyBase64Url,
          notBefore: null,
          notAfter: null,
        } as unknown as PinnedSigningKey,
      }),
    ).toThrow(/notBefore is not an RFC 3339 instant/);
  });
});

// ---------------------------------------------------------------------------
// signing_key_validity — the key's window vs. the CA-signed TSA time
// ---------------------------------------------------------------------------

describe('signing_key_validity', () => {
  // tier1-pass carries real FreeTSA + DigiCert tokens with genTime 2026-04-17.
  // Re-sign it with LEDGER_KEY so only the key window varies.
  async function tsaAnchoredBundle(): Promise<VerificationBundle> {
    return signBundle(await loadVector('tier1-pass.json'), LEDGER_KEY);
  }
  const withWindow = (notBefore: string | undefined, notAfter: string | null): VerifyOptions => ({
    signingKeys: [asSigningKey(LEDGER_KEY, { notBefore, notAfter })],
  });

  it('passes for an active key anchored after notBefore', async () => {
    const result = await verifyBundle(
      await tsaAnchoredBundle(),
      withWindow('2026-01-01T00:00:00.000Z', null),
    );
    expect(result.verdict).toBe('pass');
    expect(checkOf(result, 'signing_key_validity')?.details).toContain('2026-04-17');
  });

  it('passes for a retired key when the TSA time is inside its window', async () => {
    const result = await verifyBundle(
      await tsaAnchoredBundle(),
      withWindow('2026-01-01T00:00:00.000Z', '2026-06-01T00:00:00.000Z'),
    );
    expect(result.verdict).toBe('pass');
  });

  it('fails for a retired key when every TSA time is after notAfter', async () => {
    const result = await verifyBundle(
      await tsaAnchoredBundle(),
      withWindow('2026-01-01T00:00:00.000Z', '2026-04-01T00:00:00.000Z'),
    );
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'server_signature')?.status).toBe('pass');
    expect(checkOf(result, 'signing_key_validity')?.status).toBe('fail');
  });

  it('fails when every TSA time is before notBefore', async () => {
    const result = await verifyBundle(
      await tsaAnchoredBundle(),
      withWindow('2026-05-01T00:00:00.000Z', null),
    );
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'signing_key_validity')?.status).toBe('fail');
  });

  it('ignores the bundle-supplied external_timestamp', async () => {
    const bundle = await tsaAnchoredBundle();
    for (const anchor of bundle.anchors!) {
      if ('external_timestamp' in anchor) anchor.external_timestamp = '2026-02-01T00:00:00.000Z';
    }
    const result = await verifyBundle(
      bundle,
      withWindow('2026-01-01T00:00:00.000Z', '2026-04-01T00:00:00.000Z'),
    );
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'signing_key_validity')?.status).toBe('fail');
  });

  it('a retired key needs a TSA time: a Solana anchor alone does not satisfy it', async () => {
    const result = await run(
      await makeTier1Bundle(),
      // blockTime 2024 — inside the window, but RPC-reported, so not trusted.
      mockSolanaRpc({ tx: { blockTime: 1713000000, memo: TEST_SINGLE_LEAF_ROOT } }),
      withWindow('2020-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'),
    );
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'anchor:solana')?.status).toBe('pass');
    expect(checkOf(result, 'signing_key_validity')?.details).toContain('none is present');
  });

  it('an active key passes with only a Solana anchor', async () => {
    const result = await run(
      await makeTier1Bundle(),
      mockSolanaRpc(ROOT_MEMO_TX),
      withWindow('2026-01-01T00:00:00.000Z', null),
    );
    expect(result.verdict).toBe('pass');
  });

  it('a failed TSA anchor contributes no time', async () => {
    const bundle = await tsaAnchoredBundle();
    // Break inclusion-independent anchor binding: tokens are over a different root.
    const other = await loadVector('tier2-pass.json');
    bundle.anchors = other.anchors;
    const result = await verifyBundle(
      bundle,
      withWindow('2026-01-01T00:00:00.000Z', '2026-06-01T00:00:00.000Z'),
    );
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'signing_key_validity')?.details).toContain('none is present');
  });
});

// ---------------------------------------------------------------------------
// Merkle inclusion
// ---------------------------------------------------------------------------

describe('Merkle inclusion', () => {
  it('passes for single-leaf tree (empty siblings)', async () => {
    const result = await run(await makeTier1Bundle(), mockSolanaRpc(ROOT_MEMO_TX));
    expect(checkOf(result, 'merkle_inclusion')?.status).toBe('pass');
  });

  it('fails on tampered Merkle sibling', async () => {
    const bundle = await makeTier1Bundle({
      merkle_proof: {
        leaf_index: 0,
        siblings: [{ hash: 'f'.repeat(64), direction: 'right' }],
        root: TEST_SINGLE_LEAF_ROOT,
      },
    });
    const result = await run(bundle, mockSolanaRpc({ tx: null }));
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'merkle_inclusion')?.status).toBe('fail');
  });

  it('passes for two-leaf tree with correct proof', async () => {
    const bundle = await signBundle(
      {
        bundle_schema_version: 1,
        status: 'confirmed',
        event_hash: EH1,
        merkle_proof: {
          leaf_index: 0,
          // Proof for EH1 (index 0): sibling is leaf(EH2) with direction 'right'
          siblings: [{ hash: EH2_LEAF_HASH, direction: 'right' }],
          root: TWO_LEAF_ROOT,
        },
        anchors: [mockSolanaAnchor({ memo: TWO_LEAF_ROOT })],
        partial_anchors_reason: [],
      } satisfies VerificationBundle,
      LEDGER_KEY,
    );
    const result = await run(bundle, mockSolanaRpc({ tx: { memo: TWO_LEAF_ROOT } }));
    expect(checkOf(result, 'merkle_inclusion')?.status).toBe('pass');
    expect(result.verdict).toBe('pass');
  });
});

// ---------------------------------------------------------------------------
// Empty anchors
// ---------------------------------------------------------------------------

describe('empty anchors', () => {
  it('fails with "no anchors" when anchors array is empty on confirmed bundle', async () => {
    const result = await verifyBundle(await makeTier1Bundle({ anchors: [] }), TRUSTED);
    expect(result.verdict).toBe('fail');
    const anchorsCheck = checkOf(result, 'anchors');
    expect(anchorsCheck?.status).toBe('fail');
    expect(anchorsCheck?.details).toContain('no anchors');
  });
});

// ---------------------------------------------------------------------------
// Producer claims — the bundle's unsigned statements about its anchors
// ---------------------------------------------------------------------------

describe('producer claims', () => {
  it('are reported for a bundle that reached the anchor checks, even with no anchors', async () => {
    const result = await verifyBundle(await makeTier1Bundle({ anchors: [] }), TRUSTED);
    expect(result.producer_claims?.providers).toEqual([]);
    expect(result.producer_claims?.note).toContain(
      "Unsigned claims made by the bundle's producer, not covered by the ledger signature: the bundle names the anchor providers none and reports no failed providers",
    );
  });

  it('treat a non-list partial_anchors_reason as none, as the verdict does', async () => {
    const bundle = await makeTier1Bundle({
      partial_anchors_reason: 'digicert' as unknown as string[],
    });
    const result = await run(bundle, mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.producer_claims?.partial_anchors_reason).toEqual([]);
    expect(result.producer_claims?.note).toContain('no failed providers');
  });

  it('are absent when verification stopped before the anchors', async () => {
    const result = await verifyBundle({
      bundle_schema_version: 99,
      status: 'confirmed',
      event_hash: TEST_EVENT_HASH,
    });
    expect(result.producer_claims).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Too many anchors — at most 8 (spec § 4.5)
// ---------------------------------------------------------------------------

describe('too many anchors', () => {
  const anchors = (count: number) => Array.from({ length: count }, () => SOLANA_ANCHOR);

  it.each([
    ['a Tier 1 proof', makeTier1Bundle],
    ['a Tier 2 bundle', makeTier2Bundle],
  ])('%s with 9 anchors fails, and no request is made', async (_label, make) => {
    const fetchMock = mockSolanaRpc(ROOT_MEMO_TX);
    const result = await run(await make({ anchors: anchors(9) }), fetchMock);
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'anchors')).toEqual({
      check: 'anchors',
      status: 'fail',
      details: 'too many anchors: the bundle has 9, and at most 8 are allowed',
    });
    // Rejected whole: no anchor was looked at, whatever its type.
    expect(result.checks.filter((c) => c.check.startsWith('anchor:'))).toEqual([]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('the limit counts every anchor type, and a far larger array costs nothing either', async () => {
    const fetchMock = mockSolanaRpc(ROOT_MEMO_TX);
    const mixed = [
      ...anchors(4),
      ...Array.from({ length: 5 }, () => ({ type: 'tsa_freetsa' as const, token: 'AA==' })),
    ];
    const big = Array.from({ length: 100_000 }, () => SOLANA_ANCHOR);
    for (const list of [mixed, big]) {
      const result = await run(await makeTier1Bundle({ anchors: list }), fetchMock);
      expect(result.verdict).toBe('fail');
      expect(checkOf(result, 'anchors')?.details).toMatch(/^too many anchors/);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('8 anchors are still accepted, and each one is verified', async () => {
    const fetchMock = mockSolanaRpc(ROOT_MEMO_TX);
    const result = await run(await makeTier1Bundle({ anchors: anchors(8) }), fetchMock);
    expect(result.verdict).toBe('pass');
    expect(checkOf(result, 'anchors')).toBeUndefined();
    expect(result.checks.filter((c) => c.check === 'anchor:solana' && c.status === 'pass')).toHaveLength(8);
    expect(fetchMock.mock.calls.length).toBe(8);
  });
});

// ---------------------------------------------------------------------------
// Malformed `anchors` — bundle-controlled, so it fails, never throws
// ---------------------------------------------------------------------------

describe('malformed anchors', () => {
  const withAnchors = (anchors: unknown) =>
    makeTier1Bundle({ anchors: anchors as VerificationBundle['anchors'] });

  it('fails (does not throw) when anchors is null', async () => {
    const result = await verifyBundle(await withAnchors(null), TRUSTED);
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'merkle_inclusion')).toMatchObject({
      status: 'fail',
      details: 'confirmed bundle is missing merkle_proof or anchors',
    });
  });

  it.each([
    ['an object', {}],
    ['a string', 'solana'],
    ['a number', 1],
  ])('fails (does not throw) when anchors is %s', async (_label, anchors) => {
    const result = await verifyBundle(await withAnchors(anchors), TRUSTED);
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'anchors')).toMatchObject({
      status: 'fail',
      details: 'no anchors present in confirmed bundle',
    });
  });

  it.each([
    ['null', null],
    ['a string', 'x'],
    ['a number', 7],
  ])('records a failing anchor check for an anchor that is %s', async (_label, anchor) => {
    const result = await verifyBundle(await withAnchors([anchor]), TRUSTED);
    expect(result.verdict).toBe('fail');
    expect(result.checks.filter((c) => c.check.startsWith('anchor:'))).toEqual([
      { check: 'anchor:undefined', status: 'fail', details: 'anchor is not an object' },
    ]);
  });

  it('a non-object anchor fails the bundle even next to a good one', async () => {
    const result = await run(await withAnchors([SOLANA_ANCHOR, null]), mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'anchor:solana')?.status).toBe('pass');
    expect(checkOf(result, 'anchor:undefined')?.details).toBe('anchor is not an object');
  });
});

// ---------------------------------------------------------------------------
// Solana anchor
// ---------------------------------------------------------------------------

describe('Solana anchor', () => {
  it('passes when the memo is the Merkle root', async () => {
    const result = await run(
      await makeTier1Bundle(),
      mockSolanaRpc({ tx: { slot: 99999, memo: TEST_SINGLE_LEAF_ROOT } }),
    );
    const solanaCheck = checkOf(result, 'anchor:solana');
    expect(solanaCheck?.status).toBe('pass');
    expect(solanaCheck?.details).toContain('slot=99999');
  });

  it('leaves the sender unchecked for a caller-supplied key with no wallets given, and says so', async () => {
    const result = await run(await makeTier1Bundle(), mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.verdict).toBe('pass');
    expect(checkOf(result, 'anchor:solana')?.details).toContain('sender not checked');
  });

  it('holds a caller-supplied key to the caller-supplied anchoring wallets', async () => {
    const bundle = await makeTier1Bundle();
    const opts = (wallet: string): VerifyOptions => ({ ...TRUSTED, solanaAnchorWallets: [wallet] });

    const wrong = await run(bundle, mockSolanaRpc(ROOT_MEMO_TX), opts('SomeoneE1se11111111111111111111111111111111'));
    expect(wrong.verdict).toBe('fail');
    expect(checkOf(wrong, 'anchor:solana')?.details).toContain('not a trusted anchoring wallet');

    const right = await run(bundle, mockSolanaRpc(ROOT_MEMO_TX), opts(MOCK_FEE_PAYER));
    expect(right.verdict).toBe('pass');
    expect(checkOf(right, 'anchor:solana')?.details).toContain('trusted anchoring wallet');
  });

  it('holds a bundle not signed by a caller-supplied key to the pinned wallet, which a real TrueTake anchor satisfies', async () => {
    const real = JSON.parse(
      await readFile(resolve(__dirname, '__fixtures__', 'truetake-mainnet-anchor.json'), 'utf8'),
    ) as { signature: string; merkle_root: string; transaction_base64: string };
    // No event hashes to a real root, so Merkle inclusion (and the test
    // signature, by an unpinned key) fail; the anchor check is what is under test.
    const bundle: VerificationBundle = {
      bundle_schema_version: 1,
      status: 'confirmed',
      event_hash: TEST_EVENT_HASH,
      merkle_proof: { leaf_index: 0, siblings: [], root: real.merkle_root },
      anchors: [{ type: 'solana', signature: real.signature, cluster: 'mainnet-beta' }],
      partial_anchors_reason: [],
    };
    const rpc = () =>
      mockSolanaRpc({
        result: solanaRpcResult(Uint8Array.from(Buffer.from(real.transaction_base64, 'base64'))),
      });

    const result = await withFetch(rpc(), () => verifyBundle(bundle));
    expect(result.verdict).toBe('fail');
    const check = checkOf(result, 'anchor:solana');
    expect(check?.status).toBe('pass');
    expect(check?.details).toContain('trusted anchoring wallet');

    // There is no production anchoring wallet outside mainnet-beta: naming
    // another cluster must not make the sender check disappear, even for a
    // transaction TrueTake's wallet really signed.
    for (const cluster of ['devnet', 'testnet', 'constructor', '__proto__', 'toString']) {
      const elsewhere = { ...bundle, anchors: [{ ...bundle.anchors![0]!, cluster }] };
      const moved = await withFetch(rpc(), () => verifyBundle(elsewhere as VerificationBundle));
      const movedCheck = checkOf(moved, 'anchor:solana');
      expect(movedCheck?.status, cluster).toBe('fail');
      expect(movedCheck?.details, cluster).toContain('not a trusted anchoring wallet');
    }
  });

  it('fails when Solana RPC returns null transaction', async () => {
    const result = await run(await makeTier1Bundle(), mockSolanaRpc({ tx: null }));
    expect(result.verdict).toBe('fail');
    const solanaCheck = checkOf(result, 'anchor:solana');
    expect(solanaCheck?.status).toBe('fail');
    expect(solanaCheck?.details).toContain('transaction not found');
  });

  it('fails when the memo is not the Merkle root', async () => {
    const other = { memo: 'differentroot'.padEnd(64, '1') };
    const result = await run(
      await makeTier1Bundle({ anchors: [mockSolanaAnchor(other)] }),
      mockSolanaRpc({ tx: other }),
    );
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'anchor:solana')?.details).toContain('memo content is not the Merkle root');
  });
});

// ---------------------------------------------------------------------------
// partial verdict
// ---------------------------------------------------------------------------

describe('partial verdict', () => {
  it('returns partial when bundle has partial_anchors_reason and all checks pass', async () => {
    const bundle = await makeTier1Bundle({
      status: 'partial',
      partial_anchors_reason: ['tsa_freetsa'],
    });
    const result = await run(bundle, mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.verdict).toBe('partial');
  });

  it('returns fail (not partial) when a check fails even with partial_anchors_reason', async () => {
    const bundle = await makeTier1Bundle({
      status: 'partial',
      partial_anchors_reason: ['tsa_freetsa'],
    });
    const result = await run(bundle, mockSolanaRpc({ tx: null })); // Solana fails
    expect(result.verdict).toBe('fail');
  });

  it('returns fail (not partial) for an unsigned bundle with partial_anchors_reason', async () => {
    const bundle = await makeTier1Bundle({
      status: 'partial',
      partial_anchors_reason: ['tsa_freetsa'],
    });
    delete bundle.server_signature;
    const result = await run(bundle, mockSolanaRpc(ROOT_MEMO_TX));
    expect(result.verdict).toBe('fail');
  });
});

// ---------------------------------------------------------------------------
// issuer anchor — `pass` needs a Solana anchor from a known anchoring wallet
// ---------------------------------------------------------------------------

describe('issuer anchor', () => {
  // The pinned-key rule cannot be reached with a signed bundle in tests (no
  // production private key exists outside KMS). A caller-supplied key WITH
  // `solanaAnchorWallets` named is held to the same rule, against the named
  // wallets instead of the pinned ones.
  const WITH_WALLET: VerifyOptions = { ...TRUSTED, solanaAnchorWallets: [MOCK_FEE_PAYER] };

  /** tier1-pass: real FreeTSA + DigiCert tokens, no Solana anchor. Re-signed by LEDGER_KEY. */
  async function tsaOnlyBundle(): Promise<VerificationBundle> {
    return signBundle(await loadVector('tier1-pass.json'), LEDGER_KEY);
  }

  it('caps the verdict at partial when no Solana anchor from a known wallet is present', async () => {
    const result = await verifyBundle(await tsaOnlyBundle(), WITH_WALLET);
    expect(result.verdict).toBe('partial');
    // Nothing failed: every check that ran passed. The cap is not a failure.
    expect(result.checks.filter((c) => c.status === 'fail')).toEqual([]);
    expect(checkOf(result, 'anchor:tsa_freetsa')?.status).toBe('pass');
    expect(checkOf(result, 'anchor:tsa_digicert')?.status).toBe('pass');
    expect(checkOf(result, 'issuer_anchor')).toMatchObject({
      status: 'skip',
      details: expect.stringContaining("not tied to the ledger's anchoring wallet"),
    });
  });

  it('passes once the bundle also carries a Solana anchor from a named wallet', async () => {
    const bundle = await tsaOnlyBundle();
    const root = bundle.merkle_proof!.root;
    bundle.anchors = [...bundle.anchors!, mockSolanaAnchor({ memo: root })];
    const result = await run(bundle, mockSolanaRpc({ tx: { memo: root } }), WITH_WALLET);
    expect(result.verdict).toBe('pass');
    expect(checkOf(result, 'anchor:solana')?.details).toContain('trusted anchoring wallet');
    expect(checkOf(result, 'issuer_anchor')).toBeUndefined();
  });

  it('a Solana-only bundle from a named wallet passes', async () => {
    const result = await run(await makeTier1Bundle(), mockSolanaRpc(ROOT_MEMO_TX), WITH_WALLET);
    expect(result.verdict).toBe('pass');
    expect(checkOf(result, 'issuer_anchor')).toBeUndefined();
  });

  it('a Solana anchor from any other wallet fails; it does not merely cap', async () => {
    const result = await run(await makeTier1Bundle(), mockSolanaRpc(ROOT_MEMO_TX), {
      ...TRUSTED,
      solanaAnchorWallets: ['SomeoneE1se11111111111111111111111111111111'],
    });
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'issuer_anchor')).toBeUndefined();
  });

  it('unchanged: a caller-supplied key with NO wallets named needs no Solana anchor to pass', async () => {
    const result = await verifyBundle(await tsaOnlyBundle(), TRUSTED);
    expect(result.verdict).toBe('pass');
    expect(checkOf(result, 'issuer_anchor')).toBeUndefined();
  });

  it('is recorded alongside partial_anchors_reason', async () => {
    const bundle = { ...(await tsaOnlyBundle()), partial_anchors_reason: ['solana'] };
    const result = await verifyBundle(bundle, WITH_WALLET);
    expect(result.verdict).toBe('partial');
    expect(checkOf(result, 'issuer_anchor')?.status).toBe('skip');
  });

  it('does not turn a failing bundle into partial', async () => {
    const bundle = await tsaOnlyBundle();
    bundle.merkle_proof = { ...bundle.merkle_proof!, root: 'f'.repeat(64) };
    const result = await verifyBundle(bundle, WITH_WALLET);
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'issuer_anchor')).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Solana endpoint gives no answer — the anchor is not checked
// ---------------------------------------------------------------------------

describe('Solana endpoint gives no answer', () => {
  const down = () => mockSolanaRpc({ sequence: ['http-503'] });
  const WITH_WALLET: VerifyOptions = { ...TRUSTED, solanaAnchorWallets: [MOCK_FEE_PAYER] };

  it('is partial, with the anchor reported as not checked (wallets named)', async () => {
    const result = await run(await makeTier1Bundle(), down(), WITH_WALLET);
    expect(result.verdict).toBe('partial');
    expect(checkOf(result, 'anchor:solana')).toEqual({
      check: 'anchor:solana',
      status: 'skip',
      details: 'not checked: HTTP 503 (3 attempts) — re-run or use another RPC endpoint',
    });
    // Still says the anchoring is not tied to the wallet (spec § 5), and adds
    // that the anchor went unchecked.
    const issuerAnchor = checkOf(result, 'issuer_anchor');
    expect(issuerAnchor?.status).toBe('skip');
    expect(issuerAnchor?.details).toContain("not tied to the ledger's anchoring wallet");
    expect(issuerAnchor?.details).toContain('the Solana anchor could not be checked');
    expect(result.checks.some((c) => c.status === 'fail')).toBe(false);
  });

  it.each([
    ['HTTP 503', 'http-503', 'HTTP 503 (3 attempts)'],
    ['a refusal', 'http-403', 'HTTP 403 (1 attempt)'],
    ['a dropped connection', 'network-error', 'request failed (fetch failed) (3 attempts)'],
    ['a JSON-RPC error', 'rpc-error', 'RPC error -32005: Node is behind by 1200 slots (3 attempts)'],
  ] as const)('the CLI line shows the reason without --verbose (%s)', async (_label, step, reason) => {
    // The default report keeps 77 characters of a check's details. The
    // reason has to be inside them.
    const result = await run(
      await makeTier1Bundle(),
      mockSolanaRpc({ sequence: [step] }),
      WITH_WALLET,
    );
    const line = formatText('proof', 'proof.json', result, { useTty: false, verbose: false })
      .split('\n')
      .find((l) => l.includes('anchor:solana'));
    expect(line).toContain(`anchor:solana — not checked: ${reason}`);
  });

  it('a timeout reason survives the CLI cut too, at its longest', async () => {
    const details = 'not checked: no response within 30s (2 attempts) — re-run or use another RPC endpoint';
    const text = formatText(
      'proof',
      'proof.json',
      buildResult('pass', [
        { check: 'server_signature', status: 'pass' },
        { check: 'anchor:solana', status: 'skip', details },
      ], ''),
      { useTty: false, verbose: false },
    );
    expect(text).toContain('anchor:solana — not checked: no response within 30s (2 attempts) — re-run');
  });

  it('is partial, never pass, for a caller key with no wallets named', async () => {
    // This path has no issuer-anchor requirement, so nothing else would hold
    // it back: without the cap an RPC outage would turn into `pass` with the
    // Solana anchor never looked at.
    const result = await run(await makeTier1Bundle(), down(), TRUSTED);
    expect(result.verdict).toBe('partial');
    expect(checkOf(result, 'anchor:solana')?.status).toBe('skip');
    expect(checkOf(result, 'issuer_anchor')).toBeUndefined();
    expect(result.checks.some((c) => c.status === 'fail')).toBe(false);
  });

  it('an RPC URL that is not a URL is a failure, not "not checked"', async () => {
    const fetchMock = mockSolanaRpc(ROOT_MEMO_TX);
    const result = await run(await makeTier1Bundle(), fetchMock, {
      ...WITH_WALLET,
      solanaRpcUrl: 'api.mainnet-beta.solana.com',
    });
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'anchor:solana')).toEqual({
      check: 'anchor:solana',
      status: 'fail',
      details: 'solana anchor not verified: invalid RPC URL',
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('does not rescue a bundle that fails another check', async () => {
    const result = await run(
      await makeTier2Bundle({ server_signature: 'b'.repeat(128) }),
      down(),
      WITH_WALLET,
    );
    expect(result.verdict).toBe('fail');
  });

  it('"transaction not found" stays a failure', async () => {
    const result = await run(await makeTier1Bundle(), mockSolanaRpc({ tx: null }), WITH_WALLET);
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'anchor:solana')).toMatchObject({
      status: 'fail',
      details: expect.stringContaining('transaction not found'),
    });
  });

  it('passes when the endpoint answers on a retry', async () => {
    const flaky = mockSolanaRpc({ ...ROOT_MEMO_TX, sequence: ['not-found', 'http-429', 'tx'] });
    const result = await run(await makeTier1Bundle(), flaky, WITH_WALLET);
    expect(result.verdict).toBe('pass');
    expect(flaky.mock.calls.length).toBe(3);
  });
});

// ---------------------------------------------------------------------------
// The verdict guard, in isolation
// ---------------------------------------------------------------------------

describe('buildResult (where the verdict is formed)', () => {
  // `verifyBundle` records a `server_signature` result before it forms any
  // verdict, and returns `fail` itself when a check failed, so no bundle
  // reaches these guards on its own. They are exercised directly.
  const SIGNED: Check = { check: 'server_signature', status: 'pass' };
  const OTHER: Check = { check: 'merkle_inclusion', status: 'pass' };

  it.each(['pass', 'partial'] as const)(
    'turns %s into fail when no server_signature check was recorded, and records why',
    (verdict) => {
      const result = buildResult(verdict, [OTHER], 'rpc');
      expect(result.verdict).toBe('fail');
      expect(result.checks).toEqual([
        OTHER,
        { check: 'server_signature', status: 'fail', details: 'no verified server signature' },
      ]);
      expect(result.rpc_endpoint_used).toBe('rpc');
    },
  );

  it.each(['pass', 'partial'] as const)(
    'turns %s into fail when the recorded server_signature check did not pass',
    (verdict) => {
      for (const status of ['fail', 'skip'] as const) {
        const checks: Check[] = [{ check: 'server_signature', status }, OTHER];
        const result = buildResult(verdict, checks, '');
        expect(result.verdict).toBe('fail');
        // The existing record stands; a second one is not added.
        expect(result.checks.filter((c) => c.check === 'server_signature')).toHaveLength(1);
      }
    },
  );

  it.each(['pass', 'partial'] as const)(
    'turns %s into fail when any check failed, even with a passing signature',
    (verdict) => {
      const failed: Check = { check: 'anchor:solana', status: 'fail' };
      expect(buildResult(verdict, [SIGNED, failed], '').verdict).toBe('fail');
    },
  );

  it('a passing check under another name does not count as the signature', () => {
    const lookalike: Check = { check: 'server_signature_v2', status: 'pass' };
    expect(buildResult('pass', [lookalike], '').verdict).toBe('fail');
  });

  it('leaves a sound verdict alone', () => {
    expect(buildResult('pass', [SIGNED, OTHER], '')).toEqual({
      verdict: 'pass',
      checks: [SIGNED, OTHER],
      rpc_endpoint_used: '',
    });
    expect(buildResult('partial', [SIGNED], '').verdict).toBe('partial');
    expect(buildResult('fail', [SIGNED], '').verdict).toBe('fail');
  });

  it('caps pass at partial, with an issuer_anchor record, when the issuer anchor is missing', () => {
    const result = buildResult('pass', [SIGNED, OTHER], '', true);
    expect(result.verdict).toBe('partial');
    expect(result.checks.at(-1)).toMatchObject({ check: 'issuer_anchor', status: 'skip' });
    expect(result.checks.some((c) => c.status === 'fail')).toBe(false);
  });

  it('a missing issuer anchor never rescues or disguises a fail', () => {
    const unsigned = buildResult('pass', [OTHER], '', true);
    expect(unsigned.verdict).toBe('fail');
    expect(unsigned.checks.some((c) => c.check === 'issuer_anchor')).toBe(false);
    expect(buildResult('fail', [SIGNED], '', true).checks).toEqual([SIGNED]);
  });
});

describe('buildResult: an unchecked anchor caps the verdict', () => {
  const signed = { check: 'server_signature', status: 'pass' } as const;
  const unchecked = { check: 'anchor:solana', status: 'skip' } as const;

  it('pass becomes partial, with or without an issuer-anchor requirement', () => {
    expect(buildResult('pass', [signed, unchecked], '').verdict).toBe('partial');
    expect(buildResult('pass', [signed, unchecked], '', true).verdict).toBe('partial');
  });

  it('a skipped check that is not an anchor does not cap', () => {
    const other = { check: 'anchoring', status: 'skip' } as const;
    expect(buildResult('pass', [signed, other], '').verdict).toBe('pass');
  });

  it('fail stays fail', () => {
    const failed = { check: 'merkle_inclusion', status: 'fail' } as const;
    expect(buildResult('pass', [signed, unchecked, failed], '').verdict).toBe('fail');
  });

  it('issuer_anchor always says "not tied", and adds "could not be checked" only when so', () => {
    const NOT_TIED = "not tied to the ledger's anchoring wallet";
    const absent = buildResult('pass', [signed], '', true).checks.at(-1)!;
    expect(absent.check).toBe('issuer_anchor');
    expect(absent.details).toContain(NOT_TIED);
    expect(absent.details).not.toContain('could not be checked');

    const notChecked = buildResult('pass', [signed, unchecked], '', true).checks.at(-1)!;
    expect(notChecked.check).toBe('issuer_anchor');
    expect(notChecked.details).toContain(NOT_TIED);
    expect(notChecked.details).toContain('the Solana anchor could not be checked');
  });
});

// ---------------------------------------------------------------------------
// pending bundle
// ---------------------------------------------------------------------------

describe('pending bundle', () => {
  const pending = (): VerificationBundle => ({
    bundle_schema_version: 1,
    status: 'pending',
    event_hash: TEST_EVENT_HASH,
  });

  it('returns partial when signed, status is pending and no merkle_proof/anchors', async () => {
    const result = await verifyBundle(await signBundle(pending(), LEDGER_KEY), TRUSTED);
    expect(result.verdict).toBe('partial');
    expect(checkOf(result, 'server_signature')?.status).toBe('pass');
    expect(result.checks.some((c) => c.check === 'anchoring' && c.status === 'skip')).toBe(true);
  });

  it('returns fail when a pending bundle is unsigned', async () => {
    const result = await verifyBundle(pending(), TRUSTED);
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'server_signature')?.status).toBe('fail');
  });

  it('returns fail when a pending bundle is signed by a retired key', async () => {
    const result = await verifyBundle(await signBundle(pending(), LEDGER_KEY), {
      signingKeys: [asSigningKey(LEDGER_KEY, { notAfter: '2026-01-01T00:00:00.000Z' })],
    });
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'signing_key_validity')?.status).toBe('fail');
  });

  it('returns fail when pending Tier 2 bundle has tampered event (canonical recompute mismatch)', async () => {
    const bundle = await signBundle(
      { ...pending(), event: { tampered: true } as Record<string, unknown> },
      LEDGER_KEY,
      { embedKey: true },
    );
    const result = await verifyBundle(bundle, TRUSTED);
    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'canonical_recompute')?.status).toBe('fail');
  });
});

// ---------------------------------------------------------------------------
// Integration: real Solana devnet (gated)
// ---------------------------------------------------------------------------

describe.skipIf(!process.env['SOLANA_DEVNET_INTEGRATION'])('Solana devnet integration', () => {
  it('fetches a real devnet transaction and verifies memo', async () => {
    const sig = process.env['SOLANA_TEST_SIG'];
    const root = process.env['SOLANA_TEST_ROOT'];
    if (!sig || !root) {
      throw new Error(
        'SOLANA_DEVNET_INTEGRATION requires SOLANA_TEST_SIG and SOLANA_TEST_ROOT env vars',
      );
    }

    // The on-chain memo is used as the root directly. No leaf hashes to it,
    // so only the anchor check is asserted. LEDGER_KEY is caller-supplied and
    // no wallets are named, so the sender is not checked.
    const bundle = await signBundle(
      {
        bundle_schema_version: 1,
        status: 'confirmed',
        event_hash: TEST_EVENT_HASH,
        merkle_proof: { leaf_index: 0, siblings: [], root },
        anchors: [{ type: 'solana', signature: sig, cluster: 'devnet' }],
        partial_anchors_reason: [],
      } satisfies VerificationBundle,
      LEDGER_KEY,
    );

    const result = await verifyBundle(bundle, {
      ...TRUSTED,
      solanaRpcUrl: 'https://api.devnet.solana.com',
    });
    expect(checkOf(result, 'anchor:solana')?.status).toBe('pass');
  });
});
