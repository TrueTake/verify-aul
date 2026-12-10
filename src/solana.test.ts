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
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  MOCK_FEE_PAYER,
  SPL_MEMO_PROGRAM,
  TRUETAKE_MAINNET_WALLET,
  jsonResponse,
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

  it('does not accept the parsed-JSON response shape: only raw bytes are an answer', async () => {
    // What a node returns for `encoding: 'json'` — an RPC's own description
    // of a transaction, which proves nothing. It is not what was asked for,
    // so it is no answer about the transaction: never verified, and retried.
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
    const fetchMock = mockSolanaRpc({ result });
    const out = await withFetch(fetchMock, () => verifySolanaMemo(signature, 'mainnet-beta', ROOT));
    expect(out).toMatchObject({ verified: false, unanswered: true });
    expect(out.reason).toBe('response was not a transaction result (3 attempts)');
    expect(fetchMock.mock.calls.length).toBe(3);
  });

  it('fails a result in the requested shape whose bytes are not base64', async () => {
    const { signature } = mockSolanaTransaction({ memo: ROOT });
    const result = { slot: 1, blockTime: 1, meta: { err: null }, transaction: ['%%%', 'base64'] };
    const out = await withFetch(mockSolanaRpc({ result }), () =>
      verifySolanaMemo(signature, 'mainnet-beta', ROOT),
    );
    expect(out.unanswered).toBeUndefined();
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

  it.each([
    ['no scheme', 'api.mainnet-beta.solana.com'],
    ['a scheme that is not http(s)', 'ftp://rpc.example/'],
    ['a javascript: URL', 'javascript:alert(1)'],
    ['an empty string', ''],
  ])('an RPC URL with %s is a failure, not "unanswered", and nothing is requested', async (_l, url) => {
    // A URL that cannot be asked is not an endpoint that failed to answer:
    // re-running changes nothing, so this is not the "not checked" outcome.
    const fetchMock = mockSolanaRpc({ tx: { memo: ROOT } });
    const result = await withFetch(fetchMock, () =>
      verifySolanaMemo(mockSolanaTransaction({ memo: ROOT }).signature, 'mainnet-beta', ROOT, url),
    );
    expect(result).toMatchObject({ verified: false, reason: 'invalid RPC URL', rpcUrlUsed: url });
    expect(result.unanswered).toBeUndefined();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('accepts http: and https: RPC URLs', async () => {
    for (const url of ['http://localhost:8899', 'https://rpc.example/path?key=1']) {
      const result = await withFetch(mockSolanaRpc({ tx: { memo: ROOT } }), () =>
        verifySolanaMemo(mockSolanaTransaction({ memo: ROOT }).signature, 'devnet', ROOT, url),
      );
      expect(result.verified, url).toBe(true);
    }
  });
});

describe('verifySolanaMemo: an endpoint that is slow, flaky or down', () => {
  // The retry waits are zeroed for every test (see vitest-setup.ts); the
  // attempt limit (up to three, within the budget) is the production one.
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
    ['HTTP 408', 'http-408'],
    ['HTTP 425', 'http-425'],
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
    const fetchMock = async () => jsonResponse(body);
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(result).toMatchObject({ verified: false, unanswered: true });
  });

  it.each<[string, unknown]>([
    ['a string', 'rate limited'],
    ['an object that is not a transaction', { slot: 1 }],
    ['a number', 0],
    ['false', false],
    ['an array', []],
    ['a transaction in another encoding', { slot: 1, transaction: ['abc', 'base58'] }],
    ['a transaction that is not an encoded pair', { slot: 1, transaction: 'abc' }],
  ])('a 200 whose `result` is %s is "unanswered" and retried', async (_label, result) => {
    // Not `null` and not a transaction in the encoding asked for: no
    // statement about this transaction, so not "not found" and not a failure.
    const failing = mockSolanaRpc({ result });
    const out = await withFetch(failing, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(out).toMatchObject({ verified: false, unanswered: true });
    expect(out.reason).toBe('response was not a transaction result (3 attempts)');
    expect(failing.mock.calls.length).toBe(3);

    // A genuine anchor still verifies once a later attempt returns it.
    let call = 0;
    const recovering = async () =>
      call++ === 0
        ? jsonResponse({ jsonrpc: '2.0', id: 1, result })
        : jsonResponse({
            jsonrpc: '2.0',
            id: 1,
            result: solanaRpcResult(mockSolanaTransaction(TX).bytes),
          });
    const verified = await withFetch(recovering as never, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(verified.verified).toBe(true);
    expect(call).toBe(2);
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

  it.each<[string, MockRpcStep, string]>([
    ['HTTP 403', 'http-403', 'HTTP 403 (1 attempt)'],
    ['HTTP 404', 'http-404', 'HTTP 404 (1 attempt)'],
  ])('does not retry a refusal that a retry cannot change (%s)', async (_label, step, reason) => {
    const { result, calls } = await ask([step, 'tx']);
    expect(result).toMatchObject({ verified: false, unanswered: true });
    expect(result.reason).toBe(reason);
    expect(calls).toBe(1);
  });

  it('gives up on an endpoint that never responds, within the time budget', async () => {
    _setSolanaRpcPolicyForTests({
      backoffMs: [0],
      attemptTimeoutMs: 20,
      totalBudgetMs: 200,
      minAttemptMs: 20,
    });
    const started = Date.now();
    const { result, calls } = await ask(['hang']);
    expect(result).toMatchObject({ verified: false, unanswered: true });
    expect(result.reason).toBe('no response within 20ms (3 attempts)');
    expect(calls).toBe(3);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it('times out a response whose body stalls after the headers arrive', async () => {
    // The per-attempt timer covers the body read, not only the wait for headers.
    _setSolanaRpcPolicyForTests({
      backoffMs: [0],
      attemptTimeoutMs: 20,
      totalBudgetMs: 200,
      minAttemptMs: 20,
    });
    const started = Date.now();
    const { result, calls } = await ask(['hang-body']);
    expect(result).toMatchObject({ verified: false, unanswered: true });
    expect(result.reason).toMatch(/no response within/);
    expect(calls).toBe(3);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it('a slow first attempt does not stop a later one from verifying', async () => {
    _setSolanaRpcPolicyForTests({
      backoffMs: [0],
      attemptTimeoutMs: 20,
      totalBudgetMs: 2_000,
      minAttemptMs: 20,
    });
    const { result, calls } = await ask(['hang', 'tx']);
    expect(result.verified).toBe(true);
    expect(calls).toBe(2);
  });

  it('stops retrying once the overall budget is spent', async () => {
    _setSolanaRpcPolicyForTests({
      backoffMs: [500],
      attempts: 10,
      totalBudgetMs: 100,
      minAttemptMs: 0,
    });
    const { result, calls } = await ask(['http-503']);
    expect(result.unanswered).toBe(true);
    // The first wait alone would overrun the budget, so there is no second call.
    expect(calls).toBe(1);
  });

  it('an attempt is never given longer than the budget has left', async () => {
    // The per-attempt timeout is far above the whole budget: the attempt is
    // cut to the budget, and the call returns promptly as unanswered.
    _setSolanaRpcPolicyForTests({ backoffMs: [0], attemptTimeoutMs: 30_000, totalBudgetMs: 50 });
    const started = Date.now();
    const { result, calls } = await ask(['hang']);
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(result).toMatchObject({ verified: false, unanswered: true });
    // Under a second is given in milliseconds, never as "0s".
    expect(result.reason).toMatch(/^no response within \d\dms \(1 attempt\)$/);
    expect(calls).toBe(1);
  });

  it('does not start an attempt with too little of the budget left', async () => {
    // 300 ms budget, 200 ms per attempt, and no attempt is worth starting
    // with under 250 ms: after the first times out, 100 ms is left.
    _setSolanaRpcPolicyForTests({
      backoffMs: [0],
      attemptTimeoutMs: 200,
      totalBudgetMs: 300,
      minAttemptMs: 250,
    });
    const { result, calls } = await ask(['hang']);
    expect(result.unanswered).toBe(true);
    expect(result.reason).toBe('no response within 200ms (1 attempt)');
    expect(calls).toBe(1);
  });

  it('a timeout the budget cut short does not replace an earlier reason', async () => {
    // The 503 arrives after 300 ms of a 900 ms budget, so the second attempt
    // gets less than the full 800 ms and times out. HTTP 503 says more than
    // a timeout the verifier shortened itself, and stays the reason.
    _setSolanaRpcPolicyForTests({
      backoffMs: [0],
      attemptTimeoutMs: 800,
      totalBudgetMs: 900,
      minAttemptMs: 50,
    });
    let call = 0;
    const fetchMock = async (_url: string, init?: { signal?: AbortSignal }) => {
      if (call++ === 0) {
        await new Promise((resolve) => setTimeout(resolve, 300));
        return new Response('busy', { status: 503 });
      }
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
      });
    };
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(result.unanswered).toBe(true);
    expect(result.reason).toBe('HTTP 503 (2 attempts)');
    expect(call).toBe(2);
  });

  it('a full-length timeout does replace an earlier reason', async () => {
    _setSolanaRpcPolicyForTests({
      backoffMs: [0],
      attemptTimeoutMs: 20,
      totalBudgetMs: 2_000,
      minAttemptMs: 20,
      attempts: 2,
    });
    const { result, calls } = await ask(['http-503', 'hang']);
    expect(result.reason).toBe('no response within 20ms (2 attempts)');
    expect(calls).toBe(2);
  });

  it('waits the first backoff before retry 1 and the second before retry 2', async () => {
    _setSolanaRpcPolicyForTests({ backoffMs: [10, 300] });
    const setTimeoutSpy = vi.spyOn(globalThis, 'setTimeout');
    try {
      const { result, calls } = await ask(['http-503', 'http-503', 'tx']);
      expect(result.verified).toBe(true);
      expect(calls).toBe(3);
      // Every other timer in the call is the 30 s per-attempt timeout.
      const waits = setTimeoutSpy.mock.calls.map(([, delay]) => delay).filter((d) => d !== 30_000);
      expect(waits).toEqual([10, 300]);
    } finally {
      setTimeoutSpy.mockRestore();
    }
  });

  it('copies at most a bounded amount of endpoint text into the reason', async () => {
    const fetchMock = async () =>
      jsonResponse({ jsonrpc: '2.0', id: 1, error: { code: 1, message: 'x'.repeat(5000) } });
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(result.unanswered).toBe(true);
    expect(result.reason!.length).toBeLessThan(260);
  });

  it.each<[string, unknown, string]>([
    ['a string', 'rate limited', 'RPC error: rate limited (3 attempts)'],
    ['a number', 429, 'RPC error: 429 (3 attempts)'],
    ['true', true, 'RPC error: true (3 attempts)'],
    ['an array', ['busy'], 'RPC error: ["busy"] (3 attempts)'],
    ['an object with no code or message', { busy: true }, 'RPC error: {"busy":true} (3 attempts)'],
    [
      'an object',
      { code: -32005, message: 'Node is behind' },
      'RPC error -32005: Node is behind (3 attempts)',
    ],
  ])('reports a JSON-RPC `error` that is %s', async (_label, error, reason) => {
    const fetchMock = async () => jsonResponse({ jsonrpc: '2.0', id: 1, error });
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(result.unanswered).toBe(true);
    expect(result.reason).toBe(reason);
  });

  it.each<[string, unknown, string]>([
    ['its code', { code: 'ECONNREFUSED', message: 'connect ECONNREFUSED 127.0.0.1:8899' }, 'ECONNREFUSED'],
    ['its message, with no code', new Error('getaddrinfo ENOTFOUND rpc.example'), 'getaddrinfo ENOTFOUND rpc.example'],
  ])('a failed request names the cause by %s', async (_label, cause, detail) => {
    const fetchMock = async () => {
      throw new TypeError('fetch failed', { cause });
    };
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(result.unanswered).toBe(true);
    expect(result.reason).toBe(`request failed (fetch failed: ${detail}) (3 attempts)`);
  });

  it('strips control characters and ANSI sequences from endpoint and error text', async () => {
    const hostile = '\u001b[2J\u001b[31mPASS\u001b[0m\r\nall \u009b1mchecks\u0007 passed\u0000\u007f\u0085';
    const sig = mockSolanaTransaction(TX).signature;
    const cases: Array<[() => Promise<Response>, string]> = [
      [
        async () => jsonResponse({ jsonrpc: '2.0', id: 1, error: { code: 1, message: hostile } }),
        'RPC error 1: PASSall checks passed (3 attempts)',
      ],
      [
        async () => jsonResponse({ jsonrpc: '2.0', id: 1, error: hostile }),
        'RPC error: PASSall checks passed (3 attempts)',
      ],
      [
        async () => {
          throw new TypeError(hostile, { cause: { code: hostile } });
        },
        'request failed (PASSall checks passed: PASSall checks passed) (3 attempts)',
      ],
    ];
    for (const [fetchMock, reason] of cases) {
      const result = await withFetch(fetchMock as never, () =>
        verifySolanaMemo(sig, 'mainnet-beta', ROOT),
      );
      expect(result.unanswered).toBe(true);
      expect(result.reason).toBe(reason);
      expect(result.reason).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/);
    }
  });

  it('cancels the body of a non-2xx response instead of leaving it unread', async () => {
    const cancels: number[] = [];
    const fetchMock = async () => {
      const response = new Response('x'.repeat(1000), { status: 503 });
      const cancel = response.body!.cancel.bind(response.body);
      response.body!.cancel = async (reason?: unknown) => {
        cancels.push(1);
        return cancel(reason);
      };
      return response;
    };
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(result.reason).toBe('HTTP 503 (3 attempts)');
    expect(cancels).toHaveLength(3);
  });

  it('a body cancel that throws changes nothing', async () => {
    const fetchMock = async () => {
      const response = new Response('busy', { status: 503 });
      response.body!.cancel = async () => {
        throw new Error('already locked');
      };
      return response;
    };
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(mockSolanaTransaction(TX).signature, 'mainnet-beta', ROOT),
    );
    expect(result).toMatchObject({ unanswered: true, reason: 'HTTP 503 (3 attempts)' });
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

describe('verifySolanaMemo: the response body is read up to 1 MiB', () => {
  const TX: MockSolanaTx = { memo: ROOT };
  const MIB = 1024 * 1024;
  const sig = mockSolanaTransaction(TX).signature;
  const answer = () =>
    JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      result: solanaRpcResult(mockSolanaTransaction(TX).bytes),
    });

  it('a body over the cap is "unanswered" and retried, and is not read to the end', async () => {
    let pulled = 0;
    let cancelled = 0;
    let calls = 0;
    // An endless body, 64 KiB at a time.
    const fetchMock = async () => {
      calls++;
      return new Response(
        new ReadableStream<Uint8Array>({
          pull(controller) {
            pulled++;
            controller.enqueue(new Uint8Array(64 * 1024).fill(0x20));
          },
          cancel() {
            cancelled++;
          },
        }),
      );
    };
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(sig, 'mainnet-beta', ROOT),
    );
    expect(result).toMatchObject({ verified: false, unanswered: true });
    expect(result.reason).toBe('response too large (3 attempts)');
    expect(calls).toBe(3);
    expect(cancelled).toBe(3);
    // About 1 MiB per attempt, not more: 16 chunks reach the cap, one exceeds it.
    expect(pulled).toBeLessThanOrEqual(3 * 20);
  });

  it('a body over the cap in one chunk is "unanswered" too', async () => {
    const fetchMock = async () => new Response(' '.repeat(MIB + 1));
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(sig, 'mainnet-beta', ROOT),
    );
    expect(result).toMatchObject({ verified: false, unanswered: true });
    expect(result.reason).toBe('response too large (3 attempts)');
  });

  it('a body of exactly the cap is read and verified', async () => {
    const json = answer();
    const fetchMock = async () => new Response(json + ' '.repeat(MIB - json.length));
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(sig, 'mainnet-beta', ROOT),
    );
    expect(result.verified).toBe(true);
  });

  it('one byte more is not', async () => {
    const json = answer();
    const fetchMock = async () => new Response(json + ' '.repeat(MIB - json.length + 1));
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(sig, 'mainnet-beta', ROOT),
    );
    expect(result).toMatchObject({ verified: false, unanswered: true });
  });

  it('a body that arrives in many small chunks is reassembled', async () => {
    const bytes = new TextEncoder().encode(answer());
    const fetchMock = async () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            for (let i = 0; i < bytes.length; i += 7) controller.enqueue(bytes.subarray(i, i + 7));
            controller.close();
          },
        }),
      );
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(sig, 'mainnet-beta', ROOT),
    );
    expect(result.verified).toBe(true);
  });

  it('a response with no body at all is "unanswered"', async () => {
    const fetchMock = async () => new Response(null);
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(sig, 'mainnet-beta', ROOT),
    );
    expect(result).toMatchObject({ verified: false, unanswered: true });
    expect(result.reason).toBe('response was not JSON (3 attempts)');
  });

  it('a body that breaks off mid-read is "unanswered", with the cause', async () => {
    const fetchMock = async () =>
      new Response(
        new ReadableStream<Uint8Array>({
          pull(controller) {
            controller.error(new TypeError('terminated', { cause: { code: 'ECONNRESET' } }));
          },
        }),
      );
    const result = await withFetch(fetchMock as never, () =>
      verifySolanaMemo(sig, 'mainnet-beta', ROOT),
    );
    expect(result).toMatchObject({ verified: false, unanswered: true });
    expect(result.reason).toBe('request failed (terminated: ECONNRESET) (3 attempts)');
  });
});

describe('the test-only retry policy override', () => {
  it('is not exported from any package entry point', async () => {
    const pkg = JSON.parse(readFileSync(resolve(__dirname, '..', 'package.json'), 'utf8')) as {
      tshy: { exports: Record<string, string> };
    };
    const entries = Object.values(pkg.tshy.exports).filter((path) => path.endsWith('.ts'));
    expect(entries.sort()).toEqual(['./src/index.ts', './src/testing.ts']);
    for (const entry of entries) {
      const exported = Object.keys(
        (await import(resolve(__dirname, '..', entry))) as Record<string, unknown>,
      );
      expect(exported.length, entry).toBeGreaterThan(0);
      expect(exported, entry).not.toContain('_setSolanaRpcPolicyForTests');
      expect(exported.filter((name) => /polic/i.test(name)), entry).toEqual([]);
    }
  });

  it('can turn an answered "not found" into "not checked", but nothing into verified', async () => {
    // Why it must stay out of the entry points: it does move a result between
    // `fail` and `skip`. It cannot produce a pass.
    const sig = mockSolanaTransaction({ memo: ROOT }).signature;
    const slowNotFound = async (_url: string, init?: { signal?: AbortSignal }) =>
      new Promise<Response>((resolveResponse, reject) => {
        const timer = setTimeout(
          () => resolveResponse(jsonResponse({ jsonrpc: '2.0', id: 1, result: null })),
          50,
        );
        init?.signal?.addEventListener('abort', () => {
          clearTimeout(timer);
          reject(new DOMException('aborted', 'AbortError'));
        });
      });
    try {
      const answered = await withFetch(slowNotFound as never, () =>
        verifySolanaMemo(sig, 'mainnet-beta', ROOT),
      );
      expect(answered.verified).toBe(false);
      expect(answered.unanswered).toBeUndefined();

      _setSolanaRpcPolicyForTests({ backoffMs: [0], attemptTimeoutMs: 1 });
      const cutShort = await withFetch(slowNotFound as never, () =>
        verifySolanaMemo(sig, 'mainnet-beta', ROOT),
      );
      expect(cutShort).toMatchObject({ verified: false, unanswered: true });
    } finally {
      _setSolanaRpcPolicyForTests({ backoffMs: [0] });
    }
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
