/**
 * Shared helpers for verifier tests: throwaway signing keys, bundle signing,
 * Merkle roots and a Solana JSON-RPC mock.
 *
 * Nothing here is trusted by the production verifier. Tests opt a key in by
 * passing it as `VerifyOptions.signingKeys`.
 */

import * as ed25519 from '@noble/ed25519';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import canonicalize from 'canonicalize';
import { vi } from 'vitest';

import { signingKeyId } from '../signing-keys.js';
import { base58Decode, base58Encode } from '../solana.js';
import type { SigningKey, VerificationBundle } from '../types.js';

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

export interface TestKey {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  publicKeyBase64Url: string;
  /** `base64url(SHA-256(publicKey))[:16]` — the id a bundle carries. */
  keyId: string;
}

/** Deterministic throwaway key: the private seed is SHA-256 of `label`. */
export async function testKey(label: string): Promise<TestKey> {
  const privateKey = sha256(new TextEncoder().encode(`verify-aul test key: ${label}`));
  const publicKey = await ed25519.getPublicKeyAsync(privateKey);
  return {
    privateKey,
    publicKey,
    publicKeyBase64Url: Buffer.from(publicKey).toString('base64url'),
    keyId: signingKeyId(publicKey),
  };
}

/** `VerifyOptions.signingKeys` entry for a test key. */
export function asSigningKey(key: TestKey, window?: Omit<SigningKey, 'publicKeyBase64Url'>): SigningKey {
  return { publicKeyBase64Url: key.publicKeyBase64Url, ...window };
}

// ---------------------------------------------------------------------------
// Hashing / signing
// ---------------------------------------------------------------------------

export function eventHashFor(event: Record<string, unknown>): string {
  return bytesToHex(sha256(new TextEncoder().encode(canonicalize(event)!)));
}

/**
 * RFC 6962 single-leaf root: SHA-256(0x00 || event_hash bytes).
 * Deliberately not imported from `../merkle.js`: tests check the verifier
 * against an independent derivation.
 */
export function singleLeafRoot(eventHash: string): string {
  return bytesToHex(sha256(new Uint8Array([0x00, ...hexToBytes(eventHash)])));
}

export async function signEventHash(eventHash: string, key: TestKey): Promise<string> {
  return bytesToHex(await ed25519.signAsync(hexToBytes(eventHash), key.privateKey));
}

/**
 * Return `bundle` with `server_signature` + `signing_key_id` over its
 * `event_hash` by `key`. `embedKey` also adds the bundle-side `signing_keys`
 * array (which the verifier treats as untrusted).
 */
export async function signBundle<B extends VerificationBundle>(
  bundle: B,
  key: TestKey,
  opts: { embedKey?: boolean } = {},
): Promise<B> {
  return {
    ...bundle,
    server_signature: await signEventHash(bundle.event_hash, key),
    signing_key_id: key.keyId,
    ...(opts.embedKey
      ? {
          signing_keys: [
            {
              fingerprint: key.keyId,
              public_key_base64url: key.publicKeyBase64Url,
              status: 'active' as const,
            },
          ],
        }
      : {}),
  };
}

// ---------------------------------------------------------------------------
// Solana JSON-RPC mock
// ---------------------------------------------------------------------------

/** The program TrueTake's ledger anchors through today (mainnet anchors from 2026-12-03 on). */
export const TRUETAKE_MEMO_PROGRAM = 'Memo4c2pN8afCj432Lb7RMVKi9PbQnnW7ewFFaV3oAH';
/** SPL Memo v2 — which TrueTake's mainnet anchors also went through, 2026-04-16 to 2026-06-26. */
export const SPL_MEMO_PROGRAM = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
/** TrueTake's pinned mainnet anchoring wallet (public address). */
export const TRUETAKE_MAINNET_WALLET = '9HMQ9a8UJ7UQz99rjAkC57R31VenLNkktMTqy5DgP11o';

// Mock transactions are really signed, synchronously, so a test can name a
// transaction's signature in a bundle before any RPC call is made.
ed25519.hashes.sha512 = sha512;
const MOCK_WALLET_SEED = sha256(new TextEncoder().encode('verify-aul test wallet'));
/** Address of the wallet that signs mock transactions: nobody's anchoring wallet. */
export const MOCK_FEE_PAYER = base58Encode(ed25519.getPublicKey(MOCK_WALLET_SEED));

export interface MockSolanaTx {
  slot?: number;
  blockTime?: number;
  /** Data of a memo instruction. Omit for a transaction with no memo. */
  memo?: string;
  /** Program the memo instruction is addressed to. Default: TrueTake's memo program. */
  memoProgramId?: string;
  /** `meta.err`. Default null (success). */
  err?: unknown;
  /**
   * Put this address in the fee-payer slot while still signing with the mock
   * wallet's key — what an attacker (or a lying RPC) must do to name a wallet
   * whose key they do not hold. The signature cannot verify.
   */
  claimFeePayer?: string;
  /** 'v0' wraps the same message in the versioned format. Default 'legacy'. */
  version?: 'legacy' | 'v0';
  /** Program logs — never consulted by the verifier; here to prove that. */
  logMessages?: string[];
}

/** The log line the SPL Memo program emits for `memo`. */
export function memoLog(memo: string): string {
  return `Program log: Memo (len ${memo.length}): "${memo}"`;
}

function compactU16(value: number): number[] {
  const out: number[] = [];
  for (;;) {
    const byte = value & 0x7f;
    value >>= 7;
    if (value === 0) return [...out, byte];
    out.push(byte | 0x80);
  }
}

/** Serialize and sign the transaction `tx` describes. Deterministic. */
export function mockSolanaTransaction(tx: MockSolanaTx): { bytes: Uint8Array; signature: string } {
  const payer = tx.claimFeePayer ? base58Decode(tx.claimFeePayer)! : ed25519.getPublicKey(MOCK_WALLET_SEED);
  const program = base58Decode(tx.memoProgramId ?? TRUETAKE_MEMO_PROGRAM)!;
  const memo = tx.memo === undefined ? null : new TextEncoder().encode(tx.memo);
  const message = Uint8Array.from([
    ...(tx.version === 'v0' ? [0x80] : []),
    1, 0, 1, // header: 1 signer, 0 readonly signed, 1 readonly unsigned
    2, ...payer, ...program,
    ...new Uint8Array(32).fill(9), // recent blockhash
    ...(memo === null
      ? [0]
      : [1, 1 /* program index */, 1, 0 /* accounts: [payer] */, ...compactU16(memo.length), ...memo]),
    ...(tx.version === 'v0' ? [0] : []), // no address table lookups
  ]);
  const signature = ed25519.sign(message, MOCK_WALLET_SEED);
  return {
    bytes: Uint8Array.from([1, ...signature, ...message]),
    signature: base58Encode(signature),
  };
}

/** A bundle anchor entry naming the mock transaction `tx` describes. */
export function mockSolanaAnchor(tx: MockSolanaTx, cluster = 'mainnet-beta') {
  return { type: 'solana' as const, signature: mockSolanaTransaction(tx).signature, cluster };
}

/** The `getTransaction` (`encoding: 'base64'`) result for raw transaction bytes. */
export function solanaRpcResult(
  bytes: Uint8Array,
  meta: { slot?: number; blockTime?: number; err?: unknown; logMessages?: string[] } = {},
) {
  return {
    slot: meta.slot ?? 12345,
    blockTime: meta.blockTime ?? 1713000000,
    meta: { err: meta.err === undefined ? null : meta.err, logMessages: meta.logMessages ?? [] },
    transaction: [Buffer.from(bytes).toString('base64'), 'base64'],
  };
}

/**
 * A `fetch` stand-in for a Solana RPC `getTransaction` call. Whatever
 * signature is requested, it answers with the transaction `tx` describes, in
 * the shape a real node returns for `encoding: 'base64'`. `result` overrides
 * the whole JSON-RPC result.
 */
export function mockSolanaRpc(options: {
  tx?: MockSolanaTx | null;
  result?: unknown;
  httpError?: boolean;
}) {
  return vi.fn().mockImplementation(async () => {
    if (options.httpError) {
      return { ok: false, status: 500, statusText: 'Internal Server Error' };
    }
    const tx = options.tx;
    return {
      ok: true,
      json: async () => ({
        jsonrpc: '2.0',
        id: 1,
        result:
          options.result !== undefined
            ? options.result
            : tx === null || tx === undefined
              ? null
              : solanaRpcResult(mockSolanaTransaction(tx).bytes, tx),
      }),
    };
  });
}

/** Run `fn` with `globalThis.fetch` replaced by `fetchMock`. */
export async function withFetch<T>(
  fetchMock: ReturnType<typeof mockSolanaRpc>,
  fn: () => Promise<T>,
): Promise<T> {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = fetchMock as unknown as typeof fetch;
  try {
    return await fn();
  } finally {
    globalThis.fetch = originalFetch;
  }
}
