/**
 * Parser for the `--signing-keys <path>` file: extra ledger signing keys the
 * caller chooses to trust, on top of the production keys pinned in the
 * package (see `VerifyOptions.signingKeys`).
 *
 * Two shapes are accepted:
 *
 *   1. A JSON array of
 *      `{ "public_key_base64url": "...", "not_before"?: "<RFC 3339>" | null, "not_after"?: "<RFC 3339>" | null }`
 *
 *   2. A JWK Set as served by a TrueTake environment's
 *      `/.well-known/ledger-public-key.json` — `{ "keys": [ { "kty": "OKP",
 *      "crv": "Ed25519", "x": "..." } ] }`. A JWK Set carries no validity
 *      windows, so keys loaded this way are accepted for any anchor time —
 *      which is only right for an active key. If any entry carries a
 *      `status` other than `active`, the file is rejected.
 */

import { decodeEd25519PublicKey } from '../ed25519.js';
import { parseInstant } from '../signing-keys.js';
import type { SigningKey } from '../types.js';

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Throw unless `value` is a raw 32-byte Ed25519 public key in unpadded base64url. */
function assertPublicKey(value: string, where: string): void {
  try {
    decodeEd25519PublicKey(value);
  } catch {
    throw new Error(
      `signing keys file: ${where} is not a 32-byte Ed25519 public key ` +
        '(43 unpadded base64url characters)',
    );
  }
}

/** Parse an RFC 3339 instant, rethrowing with a message that names the file entry. */
function instant(value: string, where: string): number {
  try {
    return parseInstant(value, where);
  } catch {
    throw new Error(
      `signing keys file: ${where} is not an RFC 3339 instant with 'Z' or a numeric offset ` +
        `(for example 2026-01-01T00:00:00Z): ${value}`,
    );
  }
}

/**
 * Parse the contents of a `--signing-keys` file. Throws with a usage-grade
 * message. Every entry is validated here — key bytes, dates, window order —
 * so a malformed file is a usage error (exit 2) and never reaches
 * `verifyBundle`, where the same mistake would surface as exit 1, the code
 * for a `fail` verdict.
 */
export function parseSigningKeysFile(text: string): SigningKey[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error('signing keys file is not valid JSON');
  }

  const keys: SigningKey[] = [];

  if (Array.isArray(parsed)) {
    for (const [i, entry] of parsed.entries()) {
      if (!isRecord(entry) || typeof entry['public_key_base64url'] !== 'string') {
        throw new Error(`signing keys file: entry ${i} has no string 'public_key_base64url'`);
      }
      assertPublicKey(entry['public_key_base64url'], `entry ${i} 'public_key_base64url'`);
      const key: SigningKey = { publicKeyBase64Url: entry['public_key_base64url'] };
      const notBefore = entry['not_before'];
      const notAfter = entry['not_after'];
      let notBeforeMs: number | null = null;
      let notAfterMs: number | null = null;
      if (notBefore !== undefined && notBefore !== null) {
        if (typeof notBefore !== 'string') {
          throw new Error(`signing keys file: entry ${i} 'not_before' must be an RFC 3339 string or null`);
        }
        notBeforeMs = instant(notBefore, `entry ${i} 'not_before'`);
        key.notBefore = notBefore;
      }
      if (notAfter !== undefined && notAfter !== null) {
        if (typeof notAfter !== 'string') {
          throw new Error(
            `signing keys file: entry ${i} 'not_after' must be an RFC 3339 string or null`,
          );
        }
        notAfterMs = instant(notAfter, `entry ${i} 'not_after'`);
        key.notAfter = notAfter;
      }
      if (notBeforeMs !== null && notAfterMs !== null && notAfterMs < notBeforeMs) {
        throw new Error(`signing keys file: entry ${i} 'not_after' is earlier than 'not_before'`);
      }
      keys.push(key);
    }
  } else if (isRecord(parsed) && Array.isArray(parsed['keys'])) {
    for (const [i, jwk] of parsed['keys'].entries()) {
      if (!isRecord(jwk) || jwk['kty'] !== 'OKP' || jwk['crv'] !== 'Ed25519') {
        throw new Error(`signing keys file: keys[${i}] is not an Ed25519 (OKP) JWK`);
      }
      if (typeof jwk['x'] !== 'string') {
        throw new Error(`signing keys file: keys[${i}] has no string 'x'`);
      }
      assertPublicKey(jwk['x'], `keys[${i}] 'x'`);
      // A JWK Set has nowhere to say WHEN a key stopped being valid. Loading
      // a retired or revoked key from one would accept it for any anchor
      // time, so the whole file is refused rather than the key skipped: the
      // operator has to decide what window that key gets.
      if (jwk['status'] !== undefined && jwk['status'] !== 'active') {
        const name =
          typeof jwk['kid'] === 'string' ? `keys[${i}] (kid '${jwk['kid']}')` : `keys[${i}]`;
        throw new Error(
          `signing keys file: ${name} has status ${JSON.stringify(jwk['status'])}, not 'active'. ` +
            'A JWK Set carries no validity window, so a key that is not active cannot be ' +
            'loaded from it: list the keys in the native array format instead, giving this ' +
            "key an explicit 'not_after'",
        );
      }
      keys.push({ publicKeyBase64Url: jwk['x'] });
    }
  } else {
    throw new Error(
      "signing keys file must be a JSON array of { public_key_base64url, not_before?, not_after? } or a JWK Set ({ keys: [...] })",
    );
  }

  if (keys.length === 0) {
    throw new Error('signing keys file contains no keys');
  }
  return keys;
}
