/**
 * Fixtures-only ledger signing keys.
 *
 * **Not for production use.** These Ed25519 keys sign the reference test
 * vectors under `spec/test-vectors/`. Their private seeds are public on
 * purpose (each is `SHA-256` of the label string below), so anyone can
 * regenerate the vectors — and so nothing signed by them is evidence of
 * anything. A CI check (`npm run check:fingerprints-disjoint`) asserts none of
 * them appears in the production pin set in
 * `src/trust-anchors/signing-keys.ts`.
 *
 * The production verifier does not trust these keys. To verify a reference
 * vector, pass `FIXTURES_SIGNING_KEYS` as `VerifyOptions.signingKeys` (library)
 * or `--signing-keys spec/fixtures-trust-anchors/signing-keys.json` (CLI).
 * Without them every vector verifies `fail` on `server_signature`, which is
 * the point.
 */

import type { SigningKey } from '../../src/types.js';

/** Seed label → `SHA-256(UTF-8(label))` is the 32-byte Ed25519 private seed. */
export const FIXTURES_SIGNING_SEED_LABELS = {
  /** Signs the pass / partial vectors and the fail vectors that fail for another reason. */
  active: 'verify-aul spec fixtures signing key: active (NOT a production key)',
  /** A rotated-out key: its window closed before any vector's TSA timestamp. */
  retired: 'verify-aul spec fixtures signing key: retired (NOT a production key)',
  /** Stands in for an attacker's key. Deliberately absent from FIXTURES_SIGNING_KEYS. */
  untrusted: 'verify-aul spec fixtures signing key: untrusted (NOT a production key)',
} as const;

export const FIXTURES_ACTIVE_KEY_ID = 'i49Lt9OxooyeuOyg';
export const FIXTURES_RETIRED_KEY_ID = 'MYTe3_KS3x8ZB49Q';
export const FIXTURES_UNTRUSTED_KEY_ID = 'P8SPyYOqcIrvZzMa';

/** The untrusted key's public half — embedded in `fail-untrusted-signing-key.json`, trusted nowhere. */
export const FIXTURES_UNTRUSTED_PUBLIC_KEY = 'LOrQZqcF_e-BdfkJvFPE9N18evjCZquVifMdNsQdIm4';

/**
 * The keys a vector run trusts. Mirrors
 * `spec/fixtures-trust-anchors/signing-keys.json` (the CLI-loadable form).
 */
export const FIXTURES_SIGNING_KEYS: SigningKey[] = [
  {
    // key id i49Lt9OxooyeuOyg
    publicKeyBase64Url: 'iPnddOPSNoAsOLvYOaPMHVoQmNiem2_GntTyXFC2kWE',
    notBefore: '2026-01-01T00:00:00.000Z',
    notAfter: null,
  },
  {
    // key id MYTe3_KS3x8ZB49Q — retired before the vectors' April 2026 TSA timestamps
    publicKeyBase64Url: 'mDG7PTRZhCvBLhtwLiwv6US7pMWBAlHn9MrWBpn6mVI',
    notBefore: '2025-01-01T00:00:00.000Z',
    notAfter: '2026-01-01T00:00:00.000Z',
  },
];
