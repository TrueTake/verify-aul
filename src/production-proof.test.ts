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

import { formatJson, formatText } from './cli/report.js';
import { verifyBundle } from './core.js';
import { SOLANA_ANCHOR_WALLETS } from './trust-anchors/solana-wallets.js';
import type { Anchor, VerificationBundle, VerificationResult } from './types.js';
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
    // Each label verified against its own pinned CA.
    expect(checkOf(result, 'anchor:tsa_freetsa')?.details).toContain('ca=freetsa.pem (pinned)');
    expect(checkOf(result, 'anchor:tsa_digicert')?.details).toContain('ca=digicert.pem (pinned)');
    expect(result.producer_claims?.providers).toEqual(['tsa_freetsa', 'tsa_digicert', 'solana']);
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

// ---------------------------------------------------------------------------
// TSA labels are bound to their own CA; the provider list is unsigned
// ---------------------------------------------------------------------------

const anchors = fixture.bundle.anchors!;
const fr = anchors.find((a) => a.type === 'tsa_freetsa')! as Anchor & { token: string };
const dc = anchors.find((a) => a.type === 'tsa_digicert')! as Anchor & { token: string };
const sol = anchors.find((a) => a.type === 'solana')!;

const text = (result: VerificationResult) =>
  formatText('proof', 'proof.json', result, { useTty: false, verbose: false });

const UNSIGNED = "Unsigned claims made by the bundle's producer, not covered by the ledger signature";

describe('TSA anchor labels on the production proof', () => {
  it('a FreeTSA token relabelled tsa_digicert fails the DigiCert check', async () => {
    const result = await verify({
      ...fixture.bundle,
      anchors: [fr, { ...dc, token: fr.token }, sol],
    });

    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'anchor:tsa_freetsa')?.status).toBe('pass');
    expect(checkOf(result, 'anchor:tsa_digicert')?.status).toBe('fail');
    expect(checkOf(result, 'anchor:tsa_digicert')?.details).toContain(
      'not verified against the CA pinned for tsa_digicert (DigiCert, digicert.pem)',
    );
    const report = text(result);
    expect(report).toContain('Verdict: FAIL');
    expect(report).toContain('✗ anchor:tsa_digicert');
  });

  it('fails on the CA rule alone when the FreeTSA anchor is absent', async () => {
    const result = await verify({
      ...fixture.bundle,
      anchors: [{ ...dc, token: fr.token }, sol],
    });

    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'anchor:tsa_digicert')?.status).toBe('fail');
    expect(checkOf(result, 'anchor:tsa_digicert')?.details).toContain('digicert.pem');
    expect(text(result)).toContain('✗ anchor:tsa_digicert');
  });

  it('a DigiCert token relabelled tsa_freetsa fails the FreeTSA check', async () => {
    const result = await verify({
      ...fixture.bundle,
      anchors: [{ ...fr, token: dc.token }, sol],
    });

    expect(result.verdict).toBe('fail');
    expect(checkOf(result, 'anchor:tsa_freetsa')?.status).toBe('fail');
    expect(checkOf(result, 'anchor:tsa_freetsa')?.details).toContain(
      'not verified against the CA pinned for tsa_freetsa (FreeTSA, freetsa.pem)',
    );
    expect(text(result)).toContain('✗ anchor:tsa_freetsa');
  });

  it('with the DigiCert anchor deleted the verdict stays pass, and the report says the provider list is unsigned', async () => {
    const result = await verify({
      ...fixture.bundle,
      anchors: [fr, sol],
      partial_anchors_reason: [],
    });

    expect(result.verdict).toBe('pass');
    expect(checkOf(result, 'anchor:tsa_digicert')).toBeUndefined();
    expect(result.producer_claims?.providers).toEqual(['tsa_freetsa', 'solana']);
    expect(result.producer_claims?.note).toContain(UNSIGNED);
    expect(result.producer_claims?.note).toContain('the bundle names the anchor providers tsa_freetsa, solana');
    expect(result.producer_claims?.note).toContain('no failed providers');
    const report = text(result);
    expect(report).toContain('Verdict: PASS');
    expect(report).toContain('Producer claims (unsigned):');
    expect(report).toContain(UNSIGNED);
  });

  it('partial_anchors_reason is an unsigned claim: non-empty gives partial, emptied gives pass', async () => {
    const withReason = await verify({
      ...fixture.bundle,
      anchors: [fr, sol],
      partial_anchors_reason: ['digicert'],
    });
    expect(withReason.verdict).toBe('partial');
    expect(withReason.producer_claims?.partial_anchors_reason).toEqual(['digicert']);
    expect(withReason.producer_claims?.note).toContain('failed providers: digicert');
    expect(text(withReason)).toContain('Verdict: PARTIAL');
    expect(text(withReason)).toContain(UNSIGNED);

    const emptied = await verify({
      ...fixture.bundle,
      anchors: [fr, sol],
      partial_anchors_reason: [],
    });
    expect(emptied.verdict).toBe('pass');
    expect(emptied.producer_claims?.note).toContain(UNSIGNED);
    expect(emptied.producer_claims?.note).toContain('no failed providers');
    expect(text(emptied)).toContain('Verdict: PASS');
    expect(text(emptied)).toContain('reports no failed providers in partial_anchors_reason');
  });

  it('one token duplicated three times counts as one check', async () => {
    const result = await verify({ ...fixture.bundle, anchors: [fr, fr, fr, dc, sol] });

    expect(result.verdict).toBe('pass');
    const freetsa = result.checks.filter((c) => c.check === 'anchor:tsa_freetsa');
    expect(freetsa).toHaveLength(1);
    expect(freetsa[0]!.status).toBe('pass');
    expect(freetsa[0]!.details).toContain('3 identical tsa_freetsa anchors counted as one check');
    const report = text(result);
    expect(report.match(/anchor:tsa_freetsa/g)).toHaveLength(1);
    expect(report).toContain('Verdict: PASS');
  });

  it('copies encoded differently still count as one check', async () => {
    const wrapped = (fr.token.replace(/=+$/, '').match(/.{1,64}/g) ?? []).join('\n');
    const trailing = Buffer.concat([Buffer.from(fr.token, 'base64'), Buffer.from([0])]).toString(
      'base64',
    );
    const result = await verify({
      ...fixture.bundle,
      anchors: [fr, { ...fr, token: wrapped }, { ...fr, token: trailing }, dc, sol],
    });

    expect(result.verdict).toBe('pass');
    const freetsa = result.checks.filter((c) => c.check === 'anchor:tsa_freetsa');
    expect(freetsa).toHaveLength(1);
    expect(freetsa[0]!.details).toContain('3 identical tsa_freetsa anchors counted as one check');
    expect(text(result).match(/anchor:tsa_freetsa/g)).toHaveLength(1);
  });

  it('the JSON report carries the unsigned-claims note', async () => {
    const result = await verify(fixture.bundle);
    const json = JSON.parse(formatJson('proof', 'proof.json', result)) as {
      producer_claims?: { note: string };
    };
    expect(json.producer_claims?.note).toBe(result.producer_claims?.note);
    expect(json.producer_claims?.note).toContain(UNSIGNED);
  });

  it('sanitises and caps the claims it prints', async () => {
    const result = await verify({
      ...fixture.bundle,
      partial_anchors_reason: ['\u001b[31mx', ...Array.from({ length: 11 }, (_, i) => `p${i}`)],
    });

    expect(result.verdict).toBe('partial');
    const note = result.producer_claims!.note;
    expect(note).toMatch(/^[\x20-\x7e]*$/);
    expect(note).toContain('failed providers: ?[31mx');
    expect(result.producer_claims!.partial_anchors_reason).toHaveLength(8);
    expect(note).toContain('(and 4 more)');
    expect(text(result)).not.toContain('\u001b');
  });
});
