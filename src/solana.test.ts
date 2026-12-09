/**
 * Solana memo-anchor verification (spec § 4.5).
 *
 * The verifier fetches the transaction's raw bytes and decides who anchored
 * what from the bytes: it verifies the fee payer's Ed25519 signature over
 * the message and reads the memo out of the signed message. Mock
 * transactions here are real wire-format transactions, really signed (by a
 * test wallet). One fixture is a real TrueTake mainnet anchor.
 */

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

import {
  MOCK_FEE_PAYER,
  SPL_MEMO_PROGRAM,
  TRUETAKE_MAINNET_WALLET,
  memoLog,
  mockSolanaRpc,
  mockSolanaTransaction,
  solanaRpcResult,
  withFetch,
  type MockRpcStep,
  type MockSolanaTx,
} from './__test-utils__/signed-bundles.js';
import {
  MAX_BASE58_ADDRESS_LENGTH,
  MAX_BASE58_SIGNATURE_LENGTH,
  base58Decode,
  base58Encode,
  checkSolanaAnchorTransaction,
  decodeSolanaAddress,
  parseSolanaTransaction,
  _setSolanaRpcPolicyForTests,
  verifySolanaMemo,
} from './solana.js';
import { SOLANA_ANCHOR_WALLETS } from './trust-anchors/solana-wallets.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

const ROOT = 'ab'.repeat(32);

/** Request the transaction `tx` describes (or `sig`) from an RPC serving `tx`. */
const verify = (
  tx: MockSolanaTx,
  opts: { sig?: string; senders?: ReadonlySet<string>; root?: string } = {},
) =>
  withFetch(mockSolanaRpc({ tx }), () =>
    verifySolanaMemo(
      opts.sig ?? mockSolanaTransaction(tx).signature,
      'mainnet-beta',
      opts.root ?? ROOT,
      undefined,
      opts.senders,
    ),
  );

/** A real TrueTake mainnet anchor: public on-chain data, recorded 2026-12-08. */
const REAL = JSON.parse(
  readFileSync(resolve(__dirname, '__fixtures__', 'truetake-mainnet-anchor.json'), 'utf8'),
) as { signature: string; merkle_root: string; fee_payer: string; transaction_base64: string };
const REAL_BYTES = Uint8Array.from(Buffer.from(REAL.transaction_base64, 'base64'));
const PINNED = new Set(SOLANA_ANCHOR_WALLETS['mainnet-beta']);

describe('base58', () => {
  it('round-trips, including leading zero bytes', () => {
    for (const bytes of [
      new Uint8Array([]),
      new Uint8Array([0]),
      new Uint8Array([0, 0, 1, 2, 3]),
      new TextEncoder().encode(ROOT),
      Uint8Array.from({ length: 64 }, (_, i) => (i * 37) % 256),
    ]) {
      expect(base58Decode(base58Encode(bytes))).toEqual(bytes);
    }
  });

  it('decodes a known program id to 32 bytes', () => {
    expect(base58Decode('11111111111111111111111111111111')).toEqual(new Uint8Array(32));
    expect(base58Decode(SPL_MEMO_PROGRAM)?.length).toBe(32);
  });

  it('returns null for characters outside the alphabet', () => {
    expect(base58Decode('0OIl')).toBeNull();
  });
});

describe('base58 length caps (decoding is quadratic; the input is bundle-controlled)', () => {
  // Decoding this without a cap is minutes of BigInt arithmetic.
  const HUGE = '2'.repeat(2_000_000);

  it('base58Decode refuses anything longer than a transaction signature, without decoding', () => {
    expect(MAX_BASE58_SIGNATURE_LENGTH).toBe(88);
    expect(base58Decode('2'.repeat(88))).not.toBeNull();
    expect(base58Decode('2'.repeat(89))).toBeNull();
    const started = performance.now();
    expect(base58Decode(HUGE)).toBeNull();
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it('still decodes the longest real signature (64 bytes of 0xff is 88 characters)', () => {
    const longest = base58Encode(new Uint8Array(64).fill(0xff));
    expect(longest).toHaveLength(88);
    expect(base58Decode(longest)).toEqual(new Uint8Array(64).fill(0xff));
  });

  it('checkSolanaAnchorTransaction rejects an over-long signature before any work', async () => {
    const { bytes, signature } = mockSolanaTransaction({ memo: ROOT });
    for (const sig of [HUGE, `${signature}1`.padEnd(89, '1')]) {
      const started = performance.now();
      const result = await checkSolanaAnchorTransaction(bytes, sig, ROOT);
      expect(performance.now() - started).toBeLessThan(1000);
      expect(result).toEqual({
        ok: false,
        reason: 'anchor signature is not a base58 64-byte transaction signature',
      });
    }
  });

  it('verifySolanaMemo rejects an over-long signature without calling the RPC', async () => {
    const fetchMock = mockSolanaRpc({ tx: { memo: ROOT } });
    const started = performance.now();
    const result = await withFetch(fetchMock, () => verifySolanaMemo(HUGE, 'mainnet-beta', ROOT));
    expect(performance.now() - started).toBeLessThan(1000);
    expect(result.verified).toBe(false);
    expect(result.reason).toBe('anchor signature is not a base58 64-byte transaction signature');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('decodeSolanaAddress accepts 32-byte addresses only, and nothing over 44 characters', () => {
    expect(MAX_BASE58_ADDRESS_LENGTH).toBe(44);
    expect(decodeSolanaAddress(TRUETAKE_MAINNET_WALLET)?.length).toBe(32);
    expect(decodeSolanaAddress('11111111111111111111111111111111')).toEqual(new Uint8Array(32));
    // The longest address: 32 bytes of 0xff is 44 characters.
    expect(decodeSolanaAddress(base58Encode(new Uint8Array(32).fill(0xff)))).not.toBeNull();

    expect(decodeSolanaAddress('')).toBeNull();
    expect(decodeSolanaAddress('1111')).toBeNull(); // 4 bytes
    expect(decodeSolanaAddress('0OIl')).toBeNull(); // not base58
    expect(decodeSolanaAddress(`${TRUETAKE_MAINNET_WALLET}1`)).toBeNull(); // 45 characters
    expect(decodeSolanaAddress(mockSolanaTransaction({ memo: ROOT }).signature)).toBeNull(); // 64 bytes
    expect(decodeSolanaAddress(HUGE)).toBeNull();
    expect(decodeSolanaAddress(undefined)).toBeNull();
    expect(decodeSolanaAddress(42)).toBeNull();
  });
});

describe('a real TrueTake mainnet anchor (offline)', () => {
  it('is signed by the pinned anchoring wallet and carries its root', async () => {
    expect(PINNED.has(TRUETAKE_MAINNET_WALLET)).toBe(true);
    const result = await checkSolanaAnchorTransaction(
      REAL_BYTES,
      REAL.signature,
      REAL.merkle_root,
      PINNED,
    );
    expect(result).toEqual({ ok: true, feePayer: TRUETAKE_MAINNET_WALLET });
  });

  it('parses as a legacy transaction with one signer', () => {
    const tx = parseSolanaTransaction(REAL_BYTES);
    expect(tx.version).toBe('legacy');
    expect(tx.signatures).toHaveLength(1);
    expect(base58Encode(tx.signatures[0]!)).toBe(REAL.signature);
    expect(base58Encode(tx.accountKeys[0]!)).toBe(REAL.fee_payer);
  });

  it('fails if any single byte of the signed message is changed', async () => {
    // Byte 0 is the signature count and bytes 1..64 the signature; everything
    // after is the message the wallet signed.
    for (let i = 65; i < REAL_BYTES.length; i++) {
      const tampered = Uint8Array.from(REAL_BYTES);
      tampered[i]! ^= 0x01;
      const result = await checkSolanaAnchorTransaction(
        tampered,
        REAL.signature,
        REAL.merkle_root,
        PINNED,
      );
      expect(result.ok, `byte ${i}`).toBe(false);
    }
  });

  it('cannot be re-used for a different root', async () => {
    const result = await checkSolanaAnchorTransaction(REAL_BYTES, REAL.signature, ROOT, PINNED);
    expect(result).toMatchObject({ ok: false, reason: 'memo content is not the Merkle root' });
  });

  it('through the RPC path: passes, and fails if the endpoint reports an error', async () => {
    const ok = await withFetch(mockSolanaRpc({ result: solanaRpcResult(REAL_BYTES) }), () =>
      verifySolanaMemo(REAL.signature, 'mainnet-beta', REAL.merkle_root, undefined, PINNED),
    );
    expect(ok).toMatchObject({ verified: true, senderChecked: true, feePayer: REAL.fee_payer });

    const failedOnChain = await withFetch(
      mockSolanaRpc({ result: solanaRpcResult(REAL_BYTES, { err: { InstructionError: [0, 'x'] } }) }),
      () => verifySolanaMemo(REAL.signature, 'mainnet-beta', REAL.merkle_root, undefined, PINNED),
    );
    expect(failedOnChain.reason).toBe('transaction did not succeed on-chain');
  });
});

describe('parseSolanaTransaction', () => {
  const { bytes } = mockSolanaTransaction({ memo: ROOT });

  it('parses legacy and v0 mock transactions', () => {
    expect(parseSolanaTransaction(bytes).instructions).toHaveLength(1);
    const v0 = parseSolanaTransaction(mockSolanaTransaction({ memo: ROOT, version: 'v0' }).bytes);
    expect(v0.version).toBe(0);
    expect(new TextDecoder().decode(v0.instructions[0]!.data)).toBe(ROOT);
  });

  it('rejects every truncation and any trailing byte', () => {
    for (let length = 0; length < bytes.length; length++) {
      expect(() => parseSolanaTransaction(bytes.subarray(0, length)), `length ${length}`).toThrow();
    }
    expect(() => parseSolanaTransaction(Uint8Array.from([...bytes, 0]))).toThrow(/trailing/);
  });

  it('rejects an unknown message version', () => {
    const v0 = mockSolanaTransaction({ memo: ROOT, version: 'v0' }).bytes;
    const v1 = Uint8Array.from(v0);
    v1[65] = 0x81;
    expect(() => parseSolanaTransaction(v1)).toThrow(/unsupported message version 1/);
  });

  it('rejects a signature count that disagrees with the header', () => {
    const two = Uint8Array.from([2, ...bytes.subarray(1, 65), ...bytes.subarray(1)]);
    expect(() => parseSolanaTransaction(two)).toThrow(/signature count/);
  });
});

describe('verifySolanaMemo', () => {
  it('passes for a successful transaction whose memo is exactly the root', async () => {
    const result = await verify({ memo: ROOT, slot: 777 });
    expect(result).toMatchObject({ verified: true, slot: 777, feePayer: MOCK_FEE_PAYER });
    expect(result.senderChecked).toBe(false);
  });

  it('accepts the SPL Memo program and the v0 transaction format', async () => {
    expect((await verify({ memo: ROOT, memoProgramId: SPL_MEMO_PROGRAM })).verified).toBe(true);
    expect((await verify({ memo: ROOT, version: 'v0' })).verified).toBe(true);
  });

  it('asks the RPC for raw bytes', async () => {
    const fetchMock = mockSolanaRpc({ tx: { memo: ROOT } });
    await withFetch(fetchMock, () =>
      verifySolanaMemo(mockSolanaTransaction({ memo: ROOT }).signature, 'devnet', ROOT),
    );
    const body = JSON.parse(fetchMock.mock.calls[0]![1].body as string);
    expect(body.params[1]).toMatchObject({ encoding: 'base64', commitment: 'finalized' });
  });

  it('rejects a root that appears only in the logs', async () => {
    // Any program can log any text. The original check was a substring
    // match over these lines.
    const result = await verify({ logMessages: [memoLog(ROOT), `Program log: ${ROOT}`] });
    expect(result.verified).toBe(false);
    expect(result.reason).toBe('transaction has no memo instruction');
  });

  it('rejects a memo that merely contains the root', async () => {
    for (const memo of [`${ROOT} `, ` ${ROOT}`, `{"root":"${ROOT}"}`, ROOT + ROOT, ROOT.slice(1)]) {
      const result = await verify({ memo, logMessages: [memoLog(memo)] });
      expect(result.verified, memo).toBe(false);
      expect(result.reason).toBe('memo content is not the Merkle root');
    }
  });

  it('rejects the root in uppercase', async () => {
    expect((await verify({ memo: ROOT.toUpperCase() })).verified).toBe(false);
  });

  it('rejects the right data sent to a program that is not a memo program', async () => {
    const result = await verify({
      memo: ROOT,
      memoProgramId: '11111111111111111111111111111111',
      logMessages: [memoLog(ROOT)],
    });
    expect(result.reason).toBe('transaction has no memo instruction');
  });

  it('rejects a transaction that failed on-chain', async () => {
    const result = await verify({ memo: ROOT, err: { InstructionError: [0, 'Custom'] } });
    expect(result.reason).toBe('transaction did not succeed on-chain');
  });

  it('rejects a response for a different transaction', async () => {
    const other = mockSolanaTransaction({ memo: 'cd'.repeat(32) }).signature;
    const result = await verify({ memo: ROOT }, { sig: other });
    expect(result.verified).toBe(false);
    expect(result.reason).toMatch(/different transaction/);
  });

  it('rejects a response with no meta (cannot show success)', async () => {
    const { bytes, signature } = mockSolanaTransaction({ memo: ROOT });
    const result = { ...solanaRpcResult(bytes), meta: undefined };
    const out = await withFetch(mockSolanaRpc({ result }), () =>
      verifySolanaMemo(signature, 'devnet', ROOT),
    );
    expect(out.reason).toBe('transaction did not succeed on-chain');
  });

  it('rejects the parsed-JSON response shape: only raw bytes are accepted', async () => {
    // What a node returns for `encoding: 'json'` — an RPC's own description
    // of a transaction, which proves nothing.
    const { signature } = mockSolanaTransaction({ memo: ROOT });
    const result = {
      slot: 1,
      blockTime: 1,
      meta: { err: null },
      transaction: {
        signatures: [signature],
        message: { accountKeys: [TRUETAKE_MAINNET_WALLET], instructions: [] },
      },
    };
    const out = await withFetch(mockSolanaRpc({ result }), () =>
      verifySolanaMemo(signature, 'mainnet-beta', ROOT),
    );
    expect(out.reason).toBe('RPC response does not contain the raw transaction');
  });

  it('reports not-found for a null result', async () => {
    const out = await withFetch(mockSolanaRpc({ tx: null }), () =>
      verifySolanaMemo(mockSolanaTransaction({ memo: ROOT }).signature, 'devnet', ROOT),
    );
    expect(out.reason).toMatch(/not found/);
  });

  it('rejects a malformed anchor signature without calling the RPC', async () => {
    for (const sig of ['', 'x'.repeat(88), '0OIl', '5'.repeat(20)]) {
      const fetchMock = mockSolanaRpc({ tx: { memo: ROOT } });
      const result = await withFetch(fetchMock, () => verifySolanaMemo(sig, 'devnet', ROOT));
      expect(result.verified, sig).toBe(false);
      expect(fetchMock).not.toHaveBeenCalled();
    }
  });
});

describe('verifySolanaMemo: an endpoint that is slow, flaky or down', () => {
  // The retry waits are zeroed for every test (see vitest-setup.ts); the
  // attempt count (3) is the production one.
  afterEach(() => _setSolanaRpcPolicyForTests({ backoffMs: [0] }));

  const TX: MockSolanaTx = { memo: ROOT };
  const ask = (sequence: MockRpcStep[]) => {
    const fetchMock = mockSolanaRpc({ tx: TX, sequence });
    return withFetch(fetchMock, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    ).then((result) => ({ result, calls: fetchMock.mock.calls.length }));
  };

  it.each<[string, MockRpcStep]>([
    ['"not found" from one node', 'not-found'],
    ['a dropped connection', 'network-error'],
    ['HTTP 429', 'http-429'],
    ['HTTP 503', 'http-503'],
    ['a JSON-RPC error', 'rpc-error'],
    ['a body that is not JSON', 'not-json'],
  ])('retries after %s and verifies once the endpoint answers', async (_label, step) => {
    const { result, calls } = await ask([step, 'tx']);
    expect(result.verified).toBe(true);
    expect(result.unanswered).toBeUndefined();
    expect(calls).toBe(2);
  });

  it('"not found" on every attempt is a failure, not "unanswered"', async () => {
    // An endpoint that answers "no such transaction" has answered. This is
    // also what an invented signature looks like, so it must stay a failure.
    const { result, calls } = await ask(['not-found']);
    expect(result).toMatchObject({ verified: false });
    expect(result.unanswered).toBeUndefined();
    expect(result.reason).toMatch(/transaction not found .*\(3 attempts\)/);
    expect(calls).toBe(3);
  });

  it.each<[string, MockRpcStep, RegExp]>([
    ['never connects', 'network-error', /request failed \(fetch failed\) \(3 attempts\)/],
    ['keeps returning 503', 'http-503', /HTTP 503 \(3 attempts\)/],
    ['keeps returning a JSON-RPC error', 'rpc-error', /RPC error -32005: .* \(3 attempts\)/],
  ])('an endpoint that %s is "unanswered", never verified', async (_label, step, reason) => {
    const { result, calls } = await ask([step]);
    expect(result.verified).toBe(false);
    expect(result.unanswered).toBe(true);
    expect(result.reason).toMatch(reason);
    expect(calls).toBe(3);
  });

  it.each<[string, unknown]>([
    ['an empty object', {}],
    ['a gateway message with no result', { message: 'rate limited' }],
    ['an array', []],
    ['null', null],
  ])('a 200 whose body is %s is "unanswered", not "transaction not found"', async (_l, body) => {
    const fetchMock = async () => ({ ok: true, json: async () => body });
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(result).toMatchObject({ verified: false, unanswered: true });
  });

  it('one "not found" answer decides, whatever the other attempts did', async () => {
    // The endpoint answered once that it has no such transaction. Failing
    // before or after that answer must not soften it into "not checked".
    for (const sequence of [
      ['not-found', 'not-found', 'http-503'],
      ['http-503', 'http-503', 'not-found'],
      ['not-found', 'network-error', 'http-429'],
    ] as MockRpcStep[][]) {
      const { result } = await ask(sequence);
      expect(result.verified, sequence.join()).toBe(false);
      expect(result.unanswered, sequence.join()).toBeUndefined();
      expect(result.reason, sequence.join()).toMatch(/transaction not found/);
    }
  });

  it('does not retry a refusal that a retry cannot change (HTTP 403)', async () => {
    const { result, calls } = await ask(['http-403', 'tx']);
    expect(result).toMatchObject({ verified: false, unanswered: true });
    expect(result.reason).toBe('HTTP 403 (1 attempt)');
    expect(calls).toBe(1);
  });

  it('gives up on an endpoint that never responds, within the time budget', async () => {
    _setSolanaRpcPolicyForTests({ backoffMs: [0], attemptTimeoutMs: 20, totalBudgetMs: 200 });
    const started = Date.now();
    const { result, calls } = await ask(['hang']);
    expect(result).toMatchObject({ verified: false, unanswered: true });
    expect(result.reason).toMatch(/no response within/);
    expect(calls).toBe(3);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it('a slow first attempt does not stop a later one from verifying', async () => {
    _setSolanaRpcPolicyForTests({ backoffMs: [0], attemptTimeoutMs: 20, totalBudgetMs: 2_000 });
    const { result, calls } = await ask(['hang', 'tx']);
    expect(result.verified).toBe(true);
    expect(calls).toBe(2);
  });

  it('stops retrying once the overall budget is spent', async () => {
    _setSolanaRpcPolicyForTests({ backoffMs: [500], attempts: 10, totalBudgetMs: 100 });
    const { result, calls } = await ask(['http-503']);
    expect(result.unanswered).toBe(true);
    // The first wait alone would overrun the budget, so there is no second call.
    expect(calls).toBe(1);
  });

  it('copies at most a bounded amount of endpoint text into the reason', async () => {
    const fetchMock = async () => ({
      ok: true,
      json: async () => ({ jsonrpc: '2.0', id: 1, error: { code: 1, message: 'x'.repeat(5000) } }),
    });
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(result.unanswered).toBe(true);
    expect(result.reason!.length).toBeLessThan(260);
  });

  it('a transaction the endpoint returns is still held to every check', async () => {
    // "Unanswered" is only ever about the endpoint. A transaction that came
    // back and is wrong is a failure, however flaky the endpoint was first.
    const wrong: MockSolanaTx = { memo: 'cd'.repeat(32) };
    const fetchMock = mockSolanaRpc({ tx: wrong, sequence: ['http-503', 'tx'] });
    const result = await withFetch(fetchMock, () =>
      verifySolanaMemo(mockSolanaTransaction(wrong).signature, 'mainnet-beta', ROOT),
    );
    expect(result).toMatchObject({ verified: false, reason: 'memo content is not the Merkle root' });
    expect(result.unanswered).toBeUndefined();
  });
});

describe('verifySolanaMemo: who sent it', () => {
  it('accepts a transaction signed by an allowed wallet', async () => {
    const result = await verify({ memo: ROOT }, { senders: new Set([MOCK_FEE_PAYER]) });
    expect(result).toMatchObject({ verified: true, senderChecked: true });
  });

  it('rejects the right memo signed by anyone else', async () => {
    const result = await verify({ memo: ROOT }, { senders: PINNED });
    expect(result.verified).toBe(false);
    expect(result.reason).toMatch(/not a trusted anchoring wallet/);
    expect(result.feePayer).toBe(MOCK_FEE_PAYER);
  });

  it('an empty allowed set rejects every sender', async () => {
    expect((await verify({ memo: ROOT }, { senders: new Set() })).verified).toBe(false);
  });

  it('rejects a transaction that names a wallet it was not signed by', async () => {
    // TrueTake's address in the fee-payer slot, signed with someone else's
    // key. Fails with or without an allowed-sender list, and no fee payer is
    // reported, because nothing shows that account signed anything.
    for (const senders of [PINNED, undefined]) {
      const result = await verify(
        { memo: ROOT, claimFeePayer: TRUETAKE_MAINNET_WALLET },
        { senders },
      );
      expect(result.verified).toBe(false);
      expect(result.reason).toMatch(/signature is not valid for its fee payer/);
      expect(result.feePayer).toBeUndefined();
    }
  });

  it('rejects a genuine transaction whose memo was swapped after signing', async () => {
    const { bytes, signature } = mockSolanaTransaction({ memo: 'cd'.repeat(32) });
    const swapped = Uint8Array.from(bytes);
    swapped.set(new TextEncoder().encode(ROOT), bytes.length - 64);
    const out = await withFetch(mockSolanaRpc({ result: solanaRpcResult(swapped) }), () =>
      verifySolanaMemo(signature, 'devnet', ROOT),
    );
    expect(out.reason).toMatch(/signature is not valid/);
  });
});

// Live check against mainnet: the recorded fixture above must be what a node
// actually serves for that signature.
//   RUN_SOLANA_INTEGRATION=1 npx vitest run src/solana.test.ts
describe.skipIf(!process.env['RUN_SOLANA_INTEGRATION'])('Integration: live mainnet', () => {
  it('verifies the real TrueTake anchor against a public RPC', async () => {
    const result = await verifySolanaMemo(
      REAL.signature,
      'mainnet-beta',
      REAL.merkle_root,
      undefined,
      PINNED,
    );
    expect(result.reason).toBeUndefined();
    expect(result).toMatchObject({ verified: true, senderChecked: true });
  }, 60_000);
});
