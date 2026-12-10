/**
 * Solana memo-anchor verification via raw JSON-RPC fetch.
 *
 * Does NOT import @solana/web3.js — that package pulls large node-only
 * paths which bloat the browser bundle and break tree-shaking.
 *
 * The RPC endpoint is asked for the transaction's RAW BYTES, and everything
 * that says who anchored what is established from those bytes, not from the
 * endpoint's description of them (spec § 4.5):
 *
 *   1. the bytes parse, completely, as a Solana transaction (legacy or v0);
 *   2. its first signature is the one the bundle names;
 *   3. that signature is a valid Ed25519 signature, by the fee payer's key,
 *      over the transaction's message bytes — a Solana address IS an Ed25519
 *      public key, so this needs nothing but the transaction itself;
 *   4. when `allowedSenders` is given, the fee payer is one of them.
 *      `verifyBundle` passes TrueTake's pinned anchoring wallets for
 *      production bundles;
 *   5. the signed message contains an instruction to a known Memo program
 *      whose data is exactly the Merkle root (64 lowercase hex chars as
 *      UTF-8) — nothing more, nothing less.
 *
 * With 3–5, "this wallet signed a transaction carrying this root" is a
 * cryptographic fact. An endpoint cannot fabricate it, and program logs —
 * free text any invoked program can write — play no part.
 *
 * What is still taken on the endpoint's word:
 *
 *   6. that the transaction was included in a finalized block and succeeded
 *      (`meta.err === null`), and at which slot / time.
 *
 * A dishonest endpoint can therefore lie about WHETHER and WHEN a genuinely
 * signed anchor landed, but not about who signed it or what it says.
 */

import { verifyAsync } from '@noble/ed25519';

const DEFAULT_MAINNET_RPC = 'https://api.mainnet-beta.solana.com';

const DEFAULT_RPC_BY_CLUSTER: Record<string, string> = {
  'mainnet-beta': DEFAULT_MAINNET_RPC,
  devnet: 'https://api.devnet.solana.com',
  testnet: 'https://api.testnet.solana.com',
};

/**
 * Programs an anchor's memo instruction may be addressed to.
 *
 * Both are programs TrueTake's ledger has anchored through on mainnet, so both
 * must stay allowed: removing either fails every anchor sent through it.
 *
 *   - `MemoSq4g…` — used by TrueTake's anchors from 2026-04-16 through
 *     2026-06-26.
 *   - `Memo4c2p…` — used by TrueTake's anchors from 2026-12-03 on.
 *
 * (Date ranges read from TrueTake's on-chain mainnet anchors, 2026-12-09.)
 *
 * Membership here says where to look for the memo instruction. It does not
 * authenticate the sender, and the check does not depend on what the program
 * does when invoked: only the instruction's data is compared.
 */
export const MEMO_PROGRAM_IDS: ReadonlySet<string> = new Set([
  'Memo4c2pN8afCj432Lb7RMVKi9PbQnnW7ewFFaV3oAH',
  'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr',
]);

/** Resolve the RPC URL for a given cluster, honoring explicit overrides. */
export function resolveSolanaRpcUrl(cluster: string, override?: string): string {
  return (
    override ??
    (Object.hasOwn(DEFAULT_RPC_BY_CLUSTER, cluster) ? DEFAULT_RPC_BY_CLUSTER[cluster] : undefined) ??
    DEFAULT_MAINNET_RPC
  );
}

export interface SolanaVerifyResult {
  verified: boolean;
  /** Why verification failed. Present iff `verified` is false. */
  reason?: string;
  slot?: number;
  blockTime?: number;
  /**
   * The transaction's fee payer. Present only once the fee payer's signature
   * over the transaction has been verified.
   */
  feePayer?: string;
  /** True if the fee payer was checked against `allowedSenders`. */
  senderChecked?: boolean;
  /**
   * True when the RPC endpoint gave no answer about the transaction at all:
   * it could not be reached, timed out, refused the request or returned an
   * error. The anchor was not checked — this is not evidence for or against
   * it. Only ever set together with `verified: false`. An endpoint that
   * answers "no such transaction" is an answer, and is not this.
   */
  unanswered?: boolean;
  rpcUrlUsed: string;
}

// ---------------------------------------------------------------------------
// base58
// ---------------------------------------------------------------------------

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** Longest base58 encoding of a 64-byte transaction signature. */
export const MAX_BASE58_SIGNATURE_LENGTH = 88;
/** Longest base58 encoding of a 32-byte address. */
export const MAX_BASE58_ADDRESS_LENGTH = 44;

/**
 * Decode a base58 (Bitcoin alphabet) string. Returns null on an invalid
 * character, and on any input longer than a transaction signature
 * (`MAX_BASE58_SIGNATURE_LENGTH`): decoding is quadratic in the input length
 * and the input is often bundle-controlled, so nothing longer than the
 * longest thing this package decodes is ever worked on. The cap is here, not
 * at the call sites, so no caller can forget it.
 */
export function base58Decode(text: string): Uint8Array | null {
  if (text.length > MAX_BASE58_SIGNATURE_LENGTH) return null;
  let value = 0n;
  for (const char of text) {
    const digit = BASE58_ALPHABET.indexOf(char);
    if (digit < 0) return null;
    value = value * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.unshift(Number(value & 0xffn));
    value >>= 8n;
  }
  for (const char of text) {
    if (char !== '1') break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
}

/**
 * Decode a base58 Solana address (a 32-byte Ed25519 public key). Returns null
 * for anything else, including a string longer than an address can be —
 * rejected before any decoding work.
 */
export function decodeSolanaAddress(text: unknown): Uint8Array | null {
  if (typeof text !== 'string' || text.length > MAX_BASE58_ADDRESS_LENGTH) return null;
  const bytes = base58Decode(text);
  return bytes !== null && bytes.length === 32 ? bytes : null;
}

/** Encode bytes as base58 (Bitcoin alphabet). */
export function base58Encode(bytes: Uint8Array): string {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  let out = '';
  while (value > 0n) {
    out = BASE58_ALPHABET[Number(value % 58n)] + out;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    out = '1' + out;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Transaction wire format
// ---------------------------------------------------------------------------

export interface ParsedSolanaTransaction {
  /** 64-byte signatures, in signer order. `signatures[0]` is the fee payer's. */
  signatures: Uint8Array[];
  /** The exact bytes the signatures are over. */
  message: Uint8Array;
  version: 'legacy' | 0;
  /** Static account keys (32 bytes each). `accountKeys[0]` is the fee payer. */
  accountKeys: Uint8Array[];
  /** Top-level instructions, as signed. */
  instructions: { programIdIndex: number; data: Uint8Array }[];
}

/**
 * Parse a serialized Solana transaction (legacy or v0). Throws on anything
 * malformed, on an unknown message version, and on trailing bytes: input
 * that is not exactly one well-formed transaction is rejected, never
 * partially read.
 */
export function parseSolanaTransaction(bytes: Uint8Array): ParsedSolanaTransaction {
  let offset = 0;
  const take = (length: number): Uint8Array => {
    if (offset + length > bytes.length) throw new Error('truncated');
    const slice = bytes.subarray(offset, offset + length);
    offset += length;
    return slice;
  };
  const u8 = (): number => take(1)[0]!;
  // "compact-u16": 7 bits per byte, little-endian, at most 3 bytes.
  const compactU16 = (): number => {
    let value = 0;
    for (let i = 0; i < 3; i++) {
      const byte = u8();
      value |= (byte & 0x7f) << (7 * i);
      if ((byte & 0x80) === 0) {
        if (i > 0 && byte === 0) throw new Error('non-minimal length encoding');
        if (value > 0xffff) throw new Error('length out of range');
        return value;
      }
    }
    throw new Error('length encoding too long');
  };

  const signatureCount = compactU16();
  const signatures: Uint8Array[] = [];
  for (let i = 0; i < signatureCount; i++) signatures.push(take(64));

  const messageStart = offset;
  let version: 'legacy' | 0 = 'legacy';
  if (offset < bytes.length && (bytes[offset]! & 0x80) !== 0) {
    const prefix = u8() & 0x7f;
    if (prefix !== 0) throw new Error(`unsupported message version ${prefix}`);
    version = 0;
  }

  const numRequiredSignatures = u8();
  u8(); // numReadonlySignedAccounts
  u8(); // numReadonlyUnsignedAccounts
  if (numRequiredSignatures < 1 || numRequiredSignatures !== signatureCount) {
    throw new Error('signature count does not match the message header');
  }

  const accountCount = compactU16();
  if (accountCount < numRequiredSignatures) throw new Error('fewer accounts than signers');
  const accountKeys: Uint8Array[] = [];
  for (let i = 0; i < accountCount; i++) accountKeys.push(take(32));

  take(32); // recent blockhash

  const instructionCount = compactU16();
  const instructions: ParsedSolanaTransaction['instructions'] = [];
  for (let i = 0; i < instructionCount; i++) {
    const programIdIndex = u8();
    take(compactU16()); // account indexes
    const data = take(compactU16());
    instructions.push({ programIdIndex, data });
  }

  if (version === 0) {
    const lookupCount = compactU16();
    for (let i = 0; i < lookupCount; i++) {
      take(32); // lookup table address
      take(compactU16()); // writable indexes
      take(compactU16()); // readonly indexes
    }
  }

  if (offset !== bytes.length) throw new Error('trailing bytes after the transaction');

  return {
    signatures,
    message: bytes.subarray(messageStart),
    version,
    accountKeys,
    instructions,
  };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export type SolanaTransactionCheck =
  | { ok: true; feePayer: string }
  | { ok: false; reason: string; feePayer?: string };

/**
 * Everything about a Solana anchor that can be decided from the transaction
 * bytes alone, with no network and no trust in whoever supplied them: steps
 * 1–5 of the file header.
 *
 * @param transactionBytes - The serialized transaction
 * @param signature - Base58 transaction signature the bundle's anchor names
 * @param expectedMerkleRoot - 64-char hex Merkle root the memo must equal
 * @param allowedSenders - If given, the fee payer must be one of these
 *   addresses. An empty set rejects every transaction.
 */
export async function checkSolanaAnchorTransaction(
  transactionBytes: Uint8Array,
  signature: string,
  expectedMerkleRoot: string,
  allowedSenders?: ReadonlySet<string>,
): Promise<SolanaTransactionCheck> {
  const expectedSignature = typeof signature === 'string' ? base58Decode(signature) : null;
  if (expectedSignature === null || expectedSignature.length !== 64) {
    return { ok: false, reason: 'anchor signature is not a base58 64-byte transaction signature' };
  }

  let tx: ParsedSolanaTransaction;
  try {
    tx = parseSolanaTransaction(transactionBytes);
  } catch (err) {
    return {
      ok: false,
      reason: `malformed transaction: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!bytesEqual(tx.signatures[0]!, expectedSignature)) {
    return { ok: false, reason: 'RPC returned a different transaction than the one requested' };
  }

  // The fee payer is the first account key and the first signer.
  const feePayerKey = tx.accountKeys[0]!;
  const claimedFeePayer = base58Encode(feePayerKey);

  let signatureValid = false;
  try {
    signatureValid = await verifyAsync(tx.signatures[0]!, tx.message, feePayerKey);
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) {
    // No `feePayer` in the result: nothing shows this account signed anything.
    return {
      ok: false,
      reason: `transaction signature is not valid for its fee payer (${claimedFeePayer})`,
    };
  }
  const feePayer = claimedFeePayer;

  if (allowedSenders !== undefined && !allowedSenders.has(feePayer)) {
    return {
      ok: false,
      reason: `transaction was signed by ${feePayer}, which is not a trusted anchoring wallet`,
      feePayer,
    };
  }

  const expectedBytes = new TextEncoder().encode(expectedMerkleRoot);
  let sawMemoInstruction = false;
  const memoMatches = tx.instructions.some((instruction) => {
    // Program ids are always static account keys, never loaded from an
    // address lookup table, so indexing `accountKeys` is sufficient for v0.
    const programKey = tx.accountKeys[instruction.programIdIndex];
    if (programKey === undefined || !MEMO_PROGRAM_IDS.has(base58Encode(programKey))) return false;
    sawMemoInstruction = true;
    return bytesEqual(instruction.data, expectedBytes);
  });
  if (!memoMatches) {
    return {
      ok: false,
      reason: sawMemoInstruction
        ? 'memo content is not the Merkle root'
        : 'transaction has no memo instruction',
      feePayer,
    };
  }

  return { ok: true, feePayer };
}

function base64ToBytes(text: string): Uint8Array | null {
  try {
    const binary = atob(text);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// RPC
// ---------------------------------------------------------------------------

/**
 * How the one RPC call is bounded and retried.
 *
 * Public endpoints are slow and inconsistent: the same finalized transaction
 * has been seen to take 3–19 s, to time out, and to come back as "not found"
 * from one node and found from the next. So every attempt has a timeout,
 * and a timeout, a transport failure, an HTTP 408/425/429/5xx, a JSON-RPC
 * error, a body that is not a transaction result and a "not found" are each
 * retried: up to three attempts within 60 seconds. The budget decides how
 * many there are — an endpoint that hangs for the full 30 s gets two.
 */
interface SolanaRpcPolicy {
  /** Most attempts made, the first included. The budget may allow fewer. */
  attempts: number;
  /** Longest one attempt may take, response body included. */
  attemptTimeoutMs: number;
  /** Longest the whole call may take across attempts and waits. */
  totalBudgetMs: number;
  /** Wait before retry n (index n-1); the last entry repeats. */
  backoffMs: readonly number[];
  /**
   * No further attempt is started when less than this would be left of the
   * budget after the wait before it: too short to expect an answer in.
   */
  minAttemptMs: number;
}

/** Least budget worth starting another attempt with. */
const MIN_ATTEMPT_MS = 5_000;

const DEFAULT_RPC_POLICY: SolanaRpcPolicy = {
  attempts: 3,
  attemptTimeoutMs: 30_000,
  totalBudgetMs: 60_000,
  backoffMs: [1_000, 3_000],
  minAttemptMs: MIN_ATTEMPT_MS,
};

let rpcPolicy: SolanaRpcPolicy = DEFAULT_RPC_POLICY;

/**
 * Test-only: override the retry policy (no argument restores the default).
 * Not re-exported from the package entry points. It can move a result from
 * `fail` to `skip` / `partial` — a 1 ms timeout turns an endpoint's answered
 * "not found" into no answer at all — but never anything to `pass`: a pass
 * still needs the transaction fetched and every check on it to hold.
 */
export function _setSolanaRpcPolicyForTests(overrides?: Partial<SolanaRpcPolicy>): void {
  rpcPolicy = { ...DEFAULT_RPC_POLICY, ...overrides };
}

/**
 * One attempt's outcome. `answered: false` means the endpoint said nothing
 * about the transaction; `tx: null` means it answered that it has no such
 * finalized transaction. `timedOut` marks an attempt that ended on its timer.
 */
type RpcOutcome =
  | { answered: true; tx: SolanaTransaction | null }
  | { answered: false; reason: string; retryable: boolean; timedOut?: boolean };

const RETRYABLE_HTTP_STATUS = new Set([408, 425, 429]);

/** Cap on endpoint-supplied text copied into a check's details. */
const MAX_RPC_ERROR_TEXT = 200;

/** Largest RPC response body read. A memo transaction's is a few kilobytes. */
const MAX_RPC_RESPONSE_BYTES = 1024 * 1024;

// ESC or the one-byte CSI, then the sequence's parameter, intermediate and
// final bytes: removed whole, so no `[31m` is left behind.
const ANSI_SEQUENCE_RE = /(?:\u001b\[|\u009b)[0-?]*[ -/]*[@-~]/g;
const CONTROL_CHARACTER_RE = /[\u0000-\u001f\u007f-\u009f]/g;

/**
 * A reason built from text the endpoint or a thrown error supplied: control
 * characters removed (ANSI escape sequences included), then cut to
 * `MAX_RPC_ERROR_TEXT`.
 */
function boundedReason(text: string): string {
  return text
    .replace(ANSI_SEQUENCE_RE, '')
    .replace(CONTROL_CHARACTER_RE, '')
    .slice(0, MAX_RPC_ERROR_TEXT);
}

/** `request failed (…)` for a thrown transport error, with its cause if any. */
function requestFailedReason(err: unknown): string {
  const message = err instanceof Error ? err.message : String(err);
  // Node's fetch throws "fetch failed" and puts what happened in `cause`.
  const cause = (err as { cause?: { code?: unknown; message?: unknown } } | null)?.cause;
  const detail = cause?.code ?? cause?.message;
  return boundedReason(
    `request failed (${message}${detail === undefined ? '' : `: ${String(detail)}`})`,
  );
}

/** `30s`, or `250ms` under a second — never `0s`. */
function formatTimeout(ms: number): string {
  return ms < 1000 ? `${Math.round(ms)}ms` : `${Math.round(ms / 1000)}s`;
}

/**
 * Read a response body as text, up to `MAX_RPC_RESPONSE_BYTES`. Returns null
 * for a longer body, which is cancelled and not read further. Uses a stream
 * reader, not async iteration, so it runs in browsers as well as Node.
 */
async function readBodyCapped(response: Response): Promise<string | null> {
  const reader = response.body?.getReader();
  if (reader === undefined) return '';
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_RPC_RESPONSE_BYTES) {
      try {
        await reader.cancel();
      } catch {
        // Nothing to do: the body is abandoned either way.
      }
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

/**
 * True for a `getTransaction` result in the shape that was asked for:
 * an object whose `transaction` is `[<base64>, 'base64']`.
 */
function isRequestedTransactionShape(result: unknown): result is SolanaTransaction {
  if (result === null || typeof result !== 'object') return false;
  const transaction = (result as { transaction?: unknown }).transaction;
  return (
    Array.isArray(transaction) &&
    transaction.length === 2 &&
    typeof transaction[0] === 'string' &&
    transaction[1] === 'base64'
  );
}

async function requestTransactionOnce(
  rpcUrl: string,
  body: unknown,
  timeoutMs: number,
): Promise<RpcOutcome> {
  const controller = new AbortController();
  // The timer covers reading the body too, not just the response headers.
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const timedOut = (): RpcOutcome => ({
    answered: false,
    reason: `no response within ${formatTimeout(timeoutMs)}`,
    retryable: true,
    timedOut: true,
  });
  try {
    let response: Response;
    try {
      response = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
    } catch (err) {
      if (controller.signal.aborted) return timedOut();
      return { answered: false, reason: requestFailedReason(err), retryable: true };
    }

    if (!response.ok) {
      // The body is not read; release the connection instead of leaving it open.
      try {
        await response.body?.cancel();
      } catch {
        // Nothing to do: the response is discarded either way.
      }
      return {
        answered: false,
        reason: `HTTP ${response.status}`,
        retryable: response.status >= 500 || RETRYABLE_HTTP_STATUS.has(response.status),
      };
    }

    let text: string | null;
    try {
      text = await readBodyCapped(response);
    } catch (err) {
      if (controller.signal.aborted) return timedOut();
      return { answered: false, reason: requestFailedReason(err), retryable: true };
    }
    if (text === null) {
      return { answered: false, reason: 'response too large', retryable: true };
    }

    let json: SolanaRpcResponse | null;
    try {
      json = JSON.parse(text) as SolanaRpcResponse | null;
    } catch {
      return { answered: false, reason: 'response was not JSON', retryable: true };
    }
    if (json === null || typeof json !== 'object') {
      return { answered: false, reason: 'response was not a JSON-RPC object', retryable: true };
    }
    if (json.error) {
      // A JSON-RPC error is `{ code, message }`, but gateways send strings and
      // other shapes; those are shown as they came, not as "undefined".
      const error = json.error as { code?: unknown; message?: unknown };
      const described =
        typeof error === 'object' && (error.code !== undefined || error.message !== undefined)
          ? `RPC error ${String(error.code)}: ${String(error.message)}`
          : `RPC error: ${typeof error === 'string' ? error : JSON.stringify(error)}`;
      return { answered: false, reason: boundedReason(described), retryable: true };
    }
    // Only a body that carries a `result` member is an answer. `{}`, an
    // array or a gateway's `{"message": "rate limited"}` say nothing about
    // the transaction, and must not be read as "no such transaction".
    if (Array.isArray(json) || !Object.hasOwn(json, 'result')) {
      return { answered: false, reason: 'response was not a JSON-RPC result', retryable: true };
    }
    // And only two results are answers: `null` ("no such finalized
    // transaction"), and a transaction in the encoding that was asked for.
    // Anything else — `"rate limited"`, `{"slot": 1}`, a transaction in the
    // parsed-JSON form — is not a statement about this transaction.
    const result: unknown = json.result;
    if (result === null) return { answered: true, tx: null };
    if (!isRequestedTransactionShape(result)) {
      return { answered: false, reason: 'response was not a transaction result', retryable: true };
    }
    return { answered: true, tx: result };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Ask the endpoint for the transaction, retrying per `rpcPolicy`. Returns the
 * outcome and how many attempts were made.
 *
 * The outcome is the transaction as soon as an attempt returns one. Failing
 * that, "not found" if ANY attempt answered so, and "unanswered" only if no
 * attempt was answered at all. So the order of a flaky endpoint's failures
 * cannot turn an answered "no such transaction" into "not checked".
 *
 * Attempts stop at `policy.attempts`, or earlier when the budget has less
 * than `policy.minAttemptMs` left for another. A later attempt may still get
 * less than the full per-attempt timeout; if that shortened attempt times
 * out, the reason reported stays the earlier one (an HTTP 503, say), which
 * says more than a timeout the verifier cut short itself.
 */
async function requestTransaction(
  rpcUrl: string,
  body: unknown,
): Promise<{ outcome: RpcOutcome; attempts: number }> {
  const policy = rpcPolicy;
  const started = Date.now();
  let attempts = 0;
  let sawNotFound = false;
  let reported: RpcOutcome | undefined;
  const settle = (outcome: RpcOutcome): { outcome: RpcOutcome; attempts: number } => ({
    outcome: sawNotFound ? { answered: true, tx: null } : outcome,
    attempts,
  });
  for (;;) {
    const remaining = policy.totalBudgetMs - (Date.now() - started);
    const timeoutMs = Math.max(1, Math.min(policy.attemptTimeoutMs, remaining));
    attempts++;
    const outcome = await requestTransactionOnce(rpcUrl, body, timeoutMs);
    if (outcome.answered && outcome.tx !== null) return { outcome, attempts };
    if (outcome.answered) sawNotFound = true;
    const clippedTimeout =
      !outcome.answered && outcome.timedOut === true && timeoutMs < policy.attemptTimeoutMs;
    if (reported === undefined || !clippedTimeout) reported = outcome;
    // "Not found" is retried too: public nodes disagree about history.
    const retryable = outcome.answered || outcome.retryable;
    if (!retryable || attempts >= policy.attempts) return settle(reported);
    const wait = policy.backoffMs[Math.min(attempts - 1, policy.backoffMs.length - 1)] ?? 0;
    const leftAfterWait = policy.totalBudgetMs - (Date.now() - started) - wait;
    if (leftAfterWait <= 0 || leftAfterWait < policy.minAttemptMs) return settle(reported);
    if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
  }
}

function isHttpUrl(text: string): boolean {
  try {
    const { protocol } = new URL(text);
    return protocol === 'http:' || protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Fetch a transaction's raw bytes and verify it as a memo anchor: the checks
 * of `checkSolanaAnchorTransaction` on the bytes, plus the endpoint's report
 * that the transaction is finalized and succeeded.
 *
 * @param signature - Base58-encoded transaction signature
 * @param cluster - Cluster identifier from the bundle's anchor entry; determines the
 *   default RPC URL (`mainnet-beta`, `devnet`, or `testnet`). Explicit overrides via
 *   `rpcUrlOverride` always win.
 * @param expectedMerkleRoot - 64-char hex Merkle root the memo must equal
 * @param rpcUrlOverride - Optional RPC URL override
 * @param allowedSenders - If given, the fee payer must be one of these
 *   addresses. An empty set rejects every transaction.
 *
 * The RPC call is bounded and retried (see `SolanaRpcPolicy`). If the
 * endpoint never answers, the result is `verified: false` with
 * `unanswered: true` — "not checked", which callers must not treat as a pass
 * and need not treat as a forgery. Everything else that is not a verified
 * anchor, "transaction not found" included, is a plain failure. So is an RPC
 * URL that is not an http(s) URL: nothing was asked, and re-running cannot
 * help.
 */
export async function verifySolanaMemo(
  signature: string,
  cluster: string,
  expectedMerkleRoot: string,
  rpcUrlOverride?: string,
  allowedSenders?: ReadonlySet<string>,
): Promise<SolanaVerifyResult> {
  const rpcUrl = resolveSolanaRpcUrl(cluster, rpcUrlOverride);
  const failed = (reason: string, feePayer?: string): SolanaVerifyResult => ({
    verified: false,
    reason,
    feePayer,
    rpcUrlUsed: rpcUrl,
  });

  const signatureBytes = typeof signature === 'string' ? base58Decode(signature) : null;
  if (signatureBytes === null || signatureBytes.length !== 64) {
    return failed('anchor signature is not a base58 64-byte transaction signature');
  }

  // Not an endpoint failure: there is no endpoint. Decided before any request.
  if (!isHttpUrl(rpcUrl)) return failed('invalid RPC URL');

  const body = {
    jsonrpc: '2.0',
    id: 1,
    method: 'getTransaction',
    params: [
      signature,
      {
        encoding: 'base64',
        maxSupportedTransactionVersion: 0,
        commitment: 'finalized',
      },
    ],
  };

  const { outcome, attempts } = await requestTransaction(rpcUrl, body);
  const tries = `${attempts} attempt${attempts === 1 ? '' : 's'}`;

  if (!outcome.answered) {
    return {
      verified: false,
      unanswered: true,
      reason: `${outcome.reason} (${tries})`,
      rpcUrlUsed: rpcUrl,
    };
  }

  const tx = outcome.tx;
  if (!tx) {
    return failed(`transaction not found (or not finalized) on this cluster (${tries})`);
  }

  const encoded = Array.isArray(tx.transaction) ? tx.transaction[0] : undefined;
  const transactionBytes = typeof encoded === 'string' ? base64ToBytes(encoded) : null;
  if (transactionBytes === null) {
    return failed('RPC response does not contain the raw transaction');
  }

  const checked = await checkSolanaAnchorTransaction(
    transactionBytes,
    signature,
    expectedMerkleRoot,
    allowedSenders,
  );
  if (!checked.ok) {
    return failed(checked.reason, checked.feePayer);
  }

  // Taken on the endpoint's word: `err` must be present and null. A failed
  // transaction still lands in a block, pays its fee, and keeps its
  // instructions — but none of them ran.
  if (!tx.meta || tx.meta.err !== null) {
    return failed('transaction did not succeed on-chain', checked.feePayer);
  }

  return {
    verified: true,
    slot: tx.slot,
    blockTime: tx.blockTime ?? undefined,
    feePayer: checked.feePayer,
    senderChecked: allowedSenders !== undefined,
    rpcUrlUsed: rpcUrl,
  };
}

// ---------------------------------------------------------------------------
// JSON-RPC response types (minimal — only what we need)
// ---------------------------------------------------------------------------

interface SolanaRpcResponse {
  jsonrpc: '2.0';
  id: number;
  /** Checked before use: an endpoint can put anything here. */
  result: unknown;
  error?: unknown;
}

interface SolanaTransaction {
  slot: number;
  blockTime: number | null;
  meta?: {
    err: unknown;
  } | null;
  /** `[base64, 'base64']` for `encoding: 'base64'`. */
  transaction?: [string, string];
}
