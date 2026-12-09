/**
 * The pinned trust anchors against real TrueTake output.
 *
 * Every other test signs with fixtures keys, so none of them would notice a
 * wrong pinned signing key, a wrong signed-message convention, or a pinned
 * CA or wallet that production does not actually use. This one verifies a
 * proof the production ledger issued, with no options: the only keys, CAs
 * and wallets in play are the ones pinned in the package.
 *
 * The fixture is a real production bundle in its Tier 1 shape (the event
 * body is omitted), with the Solana RPC answer recorded at capture time so
 * the test runs offline.
 */

import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';

import { verifyBundle } from './core.js';
import { SOLANA_ANCHOR_WALLETS } from './trust-anchors/solana-wallets.js';
import type { VerificationBundle, VerificationResult } from './types.js';
import { mockSolanaRpc, withFetch } from './__test-utils__/signed-bundles.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

const fixture = JSON.parse(
  await readFile(resolve(__dirname, '__fixtures__', 'truetake-production-proof.json'), 'utf8'),
) as { bundle: VerificationBundle; solana_rpc_result: unknown };

const verify = (bundle: VerificationBundle): Promise<VerificationResult> =>
  withFetch(mockSolanaRpc({ result: fixture.solana_rpc_result }), () => verifyBundle(bundle));

const checkOf = (result: VerificationResult, name: string) =>
  result.checks.find((c) => c.check === name);

describe('a real production proof, verified with the pinned trust anchors only', () => {
  it('passes every check', async () => {
    const result = await verify(fixture.bundle);

    expect(result.checks.filter((c) => c.status !== 'pass')).toEqual([]);
    expect(result.verdict).toBe('pass');
    expect(checkOf(result, 'server_signature')?.details).toBe(
      `key=${fixture.bundle.signing_key_id} (pinned)`,
    );
    expect(checkOf(result, 'anchor:tsa_freetsa')?.status).toBe('pass');
    expect(checkOf(result, 'anchor:tsa_digicert')?.status).toBe('pass');
    expect(checkOf(result, 'anchor:solana')?.details).toContain(
      `payer=${SOLANA_ANCHOR_WALLETS['mainnet-beta']![0]} (trusted anchoring wallet)`,
    );
    expect(checkOf(result, 'signing_key_validity')?.status).toBe('pass');
  });

  it('fails when the signature is altered', async () => {
    const signature = fixture.bundle.server_signature!;
    const altered = (signature[0] === '0' ? '1' : '0') + signature.slice(1);

    const result = await verify({ ...fixture.bundle, server_signature: altered });

    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'server_signature')?.status).toBe('fail');
  });

  it('is capped at partial without its Solana anchor', async () => {
    const result = await verify({
      ...fixture.bundle,
      anchors: fixture.bundle.anchors!.filter((a) => a.type !== 'solana'),
    });

    expect(result.verdict).toBe('partial');
    expect(checkOf(result, 'issuer_anchor')?.status).toBe('skip');
  });
});
