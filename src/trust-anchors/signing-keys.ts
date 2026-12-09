/**
 * Pinned TrueTake ledger signing keys (Ed25519).
 *
 * This is the issuer trust root. `verifyBundle` accepts a `server_signature`
 * only if it verifies against the full 32-byte public key pinned here (or a
 * key the caller supplied explicitly via `VerifyOptions.signingKeys`). The
 * `signing_keys` array inside a bundle is untrusted input and is never used
 * as key material: a bundle cannot vouch for its own signer.
 *
 * Map key: the 16-char key id, `base64url(SHA-256(raw public key))[:16]` —
 * the value a bundle carries in `signing_key_id`. It only selects an entry;
 * the signature is checked against the pinned bytes. `core.ts` re-derives
 * every id from its key at load time and aborts on a mismatch.
 *
 * Validity window (compared against a CA-signed RFC 3161 `genTime`):
 *   - `notBefore` — no bundle signed by this key is anchored earlier. Set it
 *     conservatively early: too early costs nothing, too late fails genuine
 *     bundles.
 *   - `notAfter`  — `null` while the key is the live signer. It is set
 *     retroactively when the key is rotated out, to the latest anchor time
 *     of any batch that contains an event the key signed (cutover time plus
 *     the anchoring delay), in the same release that pins the successor.
 *     After that, a leaked retired key cannot sign a new event and pass: the
 *     fresh timestamp falls after `notAfter`.
 *
 * To add or rotate a key: read the raw public key from KMS
 * (`aws kms get-public-key`, last 32 bytes of the SPKI DER), not from a web
 * endpoint alone, and cross-check it against
 * https://www.truetake.com/.well-known/ledger-public-key.json.
 */

import type { SigningKey } from '../types.js';

/**
 * A pinned key is a `SigningKey` (the public, caller-facing shape) whose
 * validity window is mandatory: both bounds must be stated, `notAfter`
 * explicitly `null` while the key is live.
 */
export interface PinnedSigningKey extends SigningKey {
  /** RFC 3339 instant. Earliest anchor time accepted for this key. */
  notBefore: string;
  /** RFC 3339 instant, or `null` while the key is the live signer. */
  notAfter: string | null;
}

export const SIGNING_KEYS: Record<string, PinnedSigningKey> = {
  // TrueTake production ledger signing key (AWS KMS, Ed25519).
  // Source: AWS KMS `GetPublicKey` on the production ledger key, read
  // 2026-12-08; matches https://www.truetake.com/.well-known/ledger-public-key.json
  // (kid BmiwrRotsqh0havX, status active).
  // notBefore is the KMS key's creation time: it cannot have signed earlier.
  BmiwrRotsqh0havX: {
    publicKeyBase64Url: 'qYf0Cg3uC7oM5BQccFcA6YNmEL1Z4zgIhAggBh5UW2M',
    notBefore: '2026-04-03T14:18:47.000Z',
    notAfter: null,
  },
};
