/**
 * Parser for the `--signing-keys <path>` file: extra ledger signing keys the
 * caller chooses to trust, on top of the production keys pinned in the
 * package (see `VerifyOptions.signingKeys`).
 *
 * Two shapes are accepted:
 *
 *   1. A JSON array of
 *      `{ "public_key_base64url": "...", "not_before"?: "<ISO 8601>", "not_after"?: "<ISO 8601>" | null }`
 *
 *   2. A JWK Set as served by a TrueTake environment's
 *      `/.well-known/ledger-public-key.json` — `{ "keys": [ { "kty": "OKP",
 *      "crv": "Ed25519", "x": "..." } ] }`. A JWK Set carries no validity
 *      windows, so keys loaded this way are accepted for any anchor time.
 */

import type { SigningKey } from '../types.js';

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Parse the contents of a `--signing-keys` file. Throws with a usage-grade message. */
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
      const key: SigningKey = { publicKeyBase64Url: entry['public_key_base64url'] };
      const notBefore = entry['not_before'];
      const notAfter = entry['not_after'];
      if (notBefore !== undefined && notBefore !== null) {
        if (typeof notBefore !== 'string') {
          throw new Error(`signing keys file: entry ${i} 'not_before' must be an ISO 8601 string`);
        }
        key.notBefore = notBefore;
      }
      if (notAfter !== undefined && notAfter !== null) {
        if (typeof notAfter !== 'string') {
          throw new Error(
            `signing keys file: entry ${i} 'not_after' must be an ISO 8601 string or null`,
          );
        }
        key.notAfter = notAfter;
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
