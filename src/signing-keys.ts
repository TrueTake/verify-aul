/**
 * Resolution of the trusted ledger signing-key set.
 *
 * The trusted set is the keys pinned in `trust-anchors/signing-keys.ts` plus
 * any the caller supplied explicitly. A bundle's `signing_key_id` selects one
 * entry; the signature is then verified against that entry's bytes. Nothing in
 * the bundle contributes key material.
 */

import { sha256 } from '@noble/hashes/sha2.js';

import { bytesToBase64url, decodeEd25519PublicKey } from './ed25519.js';
import { SIGNING_KEYS, type PinnedSigningKey } from './trust-anchors/signing-keys.js';
import type { Check, SigningKey } from './types.js';

export interface TrustedSigningKey {
  /** `base64url(SHA-256(publicKey))[:16]` — what a bundle carries as `signing_key_id`. */
  keyId: string;
  publicKey: Uint8Array;
  /** Epoch ms, or null for no lower bound. */
  notBefore: number | null;
  /** Epoch ms, or null while the key is active. */
  notAfter: number | null;
  source: 'pinned' | 'caller-supplied';
}

/** Derive the 16-char key id from raw public key bytes. */
export function signingKeyId(publicKey: Uint8Array): string {
  return bytesToBase64url(sha256(publicKey)).slice(0, 16);
}

const RFC3339_INSTANT =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-](\d{2}):(\d{2}))$/;

/**
 * Parse a strict RFC 3339 instant (`2026-01-01T00:00:00Z`,
 * `2026-01-01T00:00:00.000+02:00`) to epoch milliseconds. Throws on anything
 * else.
 *
 * A `Z` or numeric offset is required. `Date.parse` alone also accepts
 * timezone-less and non-ISO strings and reads them in the machine's local
 * timezone, so the same key window would differ from one verifier to the next.
 */
export function parseInstant(value: unknown, what: string): number {
  const invalid = (): Error =>
    new Error(
      `[verify-aul] ${what} is not an RFC 3339 instant with 'Z' or a numeric offset ` +
        `(for example 2026-01-01T00:00:00Z): ${String(value)}`,
    );
  if (typeof value !== 'string') throw invalid();
  const match = RFC3339_INSTANT.exec(value);
  if (!match) throw invalid();
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const offsetHour = match[7] === undefined ? 0 : Number(match[7]);
  const offsetMinute = match[8] === undefined ? 0 : Number(match[8]);
  // Days in the month; day 0 of the next month is the last day of this one.
  const daysInMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > daysInMonth ||
    hour > 23 ||
    minute > 59 ||
    second > 59 ||
    offsetHour > 23 ||
    offsetMinute > 59
  ) {
    throw invalid();
  }
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) throw invalid();
  return ms;
}

function assertWindowOrdered(key: TrustedSigningKey): void {
  if (key.notBefore !== null && key.notAfter !== null && key.notAfter < key.notBefore) {
    throw new Error(`[verify-aul] signing key ${key.keyId}: notAfter is earlier than notBefore`);
  }
}

/**
 * Parse and self-check a pinned key map. Throws if any entry is malformed or
 * its map key does not equal the id derived from its public key — the same
 * load-time abort the CA trust anchors get on a pin mismatch.
 */
export function resolvePinnedSigningKeys(
  pinned: Record<string, PinnedSigningKey>,
): Map<string, TrustedSigningKey> {
  const out = new Map<string, TrustedSigningKey>();
  for (const [keyId, entry] of Object.entries(pinned)) {
    const publicKey = decodeEd25519PublicKey(entry.publicKeyBase64Url);
    const derived = signingKeyId(publicKey);
    if (derived !== keyId) {
      throw new Error(
        `[verify-aul] SIGNING KEY PIN MISMATCH for ${keyId}!\n` +
          `  Key id derived from the pinned public key: ${derived}\n` +
          'The pinned signing key has been altered. Verification aborted.',
      );
    }
    const key: TrustedSigningKey = {
      keyId,
      publicKey,
      notBefore: parseInstant(entry.notBefore, `signing key ${keyId} notBefore`),
      notAfter:
        entry.notAfter === null ? null : parseInstant(entry.notAfter, `signing key ${keyId} notAfter`),
      source: 'pinned',
    };
    assertWindowOrdered(key);
    out.set(keyId, key);
  }
  return out;
}

let _pinned: Map<string, TrustedSigningKey> | undefined;

/**
 * The trusted key set for one verification: pinned keys, extended by any
 * caller-supplied keys. A pinned key wins over a supplied key with the same
 * id. Throws on a malformed supplied key (a caller error, not a bundle error).
 */
export function resolveTrustedSigningKeys(
  callerKeys: SigningKey[] | undefined,
): Map<string, TrustedSigningKey> {
  _pinned ??= resolvePinnedSigningKeys(SIGNING_KEYS);
  if (!callerKeys || callerKeys.length === 0) return _pinned;

  const out = new Map(_pinned);
  for (const supplied of callerKeys) {
    const publicKey = decodeEd25519PublicKey(supplied.publicKeyBase64Url);
    const keyId = signingKeyId(publicKey);
    if (out.has(keyId) && out.get(keyId)!.source === 'pinned') continue;
    const key: TrustedSigningKey = {
      keyId,
      publicKey,
      // Unlike a pinned key, a caller-supplied key may leave either bound out;
      // `null` and absent both mean "no bound".
      notBefore:
        supplied.notBefore === undefined || supplied.notBefore === null
          ? null
          : parseInstant(supplied.notBefore, `signingKeys entry ${keyId} notBefore`),
      notAfter:
        supplied.notAfter === undefined || supplied.notAfter === null
          ? null
          : parseInstant(supplied.notAfter, `signingKeys entry ${keyId} notAfter`),
      source: 'caller-supplied',
    };
    assertWindowOrdered(key);
    out.set(keyId, key);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Validity-window check
// ---------------------------------------------------------------------------

export const SIGNING_KEY_VALIDITY_CHECK = 'signing_key_validity';

const iso = (ms: number): string => new Date(ms).toISOString();

/**
 * Check that the bundle was anchored while its signing key was valid.
 *
 * An Ed25519 signature carries no time, so the time comes from the anchors.
 * Only RFC 3161 `genTime` values from tokens that passed verification count:
 * they are signed by a pinned CA. Bundle-supplied timestamps and RPC-reported
 * Solana block times are not used.
 *
 * - Active key (`notAfter === null`): passes when there is no trusted time to
 *   compare (nothing to bound); otherwise some `genTime` must be at or after
 *   `notBefore`.
 * - Retired key: some verified `genTime` must fall inside
 *   `[notBefore, notAfter]`. With none, the check fails — a leaked retired key
 *   must not be able to sign new events, and without a trusted timestamp
 *   there is no way to tell old from new.
 */
export function checkSigningKeyValidity(
  key: TrustedSigningKey,
  verifiedTsaGenTimes: Date[],
): Check {
  const check = SIGNING_KEY_VALIDITY_CHECK;
  if (key.notBefore === null && key.notAfter === null) {
    return { check, status: 'pass', details: `key ${key.keyId} has no validity window` };
  }

  const times = verifiedTsaGenTimes.map((d) => d.getTime()).filter((t) => !Number.isNaN(t));
  const window =
    `${key.notBefore === null ? '(unbounded)' : iso(key.notBefore)} → ` +
    `${key.notAfter === null ? '(active)' : iso(key.notAfter)}`;

  if (times.length === 0) {
    if (key.notAfter === null) {
      return {
        check,
        status: 'pass',
        details: `key ${key.keyId} is active; no verified TSA timestamp to compare`,
      };
    }
    return {
      check,
      status: 'fail',
      details:
        `key ${key.keyId} was retired at ${iso(key.notAfter)}; a verified TSA timestamp ` +
        'inside its validity window is required and none is present',
    };
  }

  const inWindow = times.find(
    (t) =>
      (key.notBefore === null || t >= key.notBefore) && (key.notAfter === null || t <= key.notAfter),
  );
  if (inWindow !== undefined) {
    return {
      check,
      status: 'pass',
      details: `anchored ${iso(inWindow)}, within key ${key.keyId} validity (${window})`,
    };
  }
  return {
    check,
    status: 'fail',
    details:
      `no verified TSA timestamp (${times.map(iso).join(', ')}) falls within ` +
      `key ${key.keyId} validity (${window})`,
  };
}
