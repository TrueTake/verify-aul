import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import { FIXTURES_SIGNING_KEYS } from '../../spec/fixtures-trust-anchors/signing-keys.js';
import { verifyBundle } from '../core.js';
import type { VerificationBundle } from '../types.js';

import { parseSigningKeysFile } from './signing-keys-file.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const SPEC_DIR = resolve(__dirname, '..', '..', 'spec');
const KEY = 'iPnddOPSNoAsOLvYOaPMHVoQmNiem2_GntTyXFC2kWE';

describe('parseSigningKeysFile', () => {
  it('parses the native array shape with optional windows', () => {
    expect(
      parseSigningKeysFile(
        JSON.stringify([
          { public_key_base64url: KEY },
          { public_key_base64url: KEY, not_before: '2026-01-01T00:00:00Z', not_after: null },
          { public_key_base64url: KEY, not_after: '2026-06-01T00:00:00Z' },
        ]),
      ),
    ).toEqual([
      { publicKeyBase64Url: KEY },
      { publicKeyBase64Url: KEY, notBefore: '2026-01-01T00:00:00Z' },
      { publicKeyBase64Url: KEY, notAfter: '2026-06-01T00:00:00Z' },
    ]);
  });

  it('parses a JWK Set as served by /.well-known/ledger-public-key.json', () => {
    const jwks = {
      keys: [
        { kty: 'OKP', crv: 'Ed25519', x: KEY, kid: 'i49Lt9OxooyeuOyg', alg: 'EdDSA', status: 'active' },
      ],
      schema_version: '2.0',
    };
    expect(parseSigningKeysFile(JSON.stringify(jwks))).toEqual([{ publicKeyBase64Url: KEY }]);
  });

  it('accepts null windows and RFC 3339 offsets in the native shape', () => {
    expect(
      parseSigningKeysFile(
        JSON.stringify([
          { public_key_base64url: KEY, not_before: null, not_after: null },
          {
            public_key_base64url: KEY,
            not_before: '2026-01-01T00:00:00.000+02:00',
            not_after: '2026-06-01T00:00:00-05:00',
          },
        ]),
      ),
    ).toEqual([
      { publicKeyBase64Url: KEY },
      {
        publicKeyBase64Url: KEY,
        notBefore: '2026-01-01T00:00:00.000+02:00',
        notAfter: '2026-06-01T00:00:00-05:00',
      },
    ]);
  });

  // Each case asserts its own message: every error says "signing keys file",
  // so matching on that alone would pass whichever branch threw.
  it.each([
    ['not JSON', '{nope', 'signing keys file is not valid JSON'],
    [
      'wrong top-level shape',
      '{"public_key_base64url":"x"}',
      'signing keys file must be a JSON array of { public_key_base64url, not_before?, not_after? } or a JWK Set ({ keys: [...] })',
    ],
    ['empty array', '[]', 'signing keys file contains no keys'],
    ['empty JWK Set', '{"keys":[]}', 'signing keys file contains no keys'],
    [
      'entry without a key',
      '[{"not_before":"2026-01-01T00:00:00Z"}]',
      "signing keys file: entry 0 has no string 'public_key_base64url'",
    ],
    [
      'entry that is not an object',
      `[{"public_key_base64url":"${KEY}"},"${KEY}"]`,
      "signing keys file: entry 1 has no string 'public_key_base64url'",
    ],
    [
      'non-string not_after',
      `[{"public_key_base64url":"${KEY}","not_after":5}]`,
      "signing keys file: entry 0 'not_after' must be an RFC 3339 string or null",
    ],
    [
      'non-string not_before',
      `[{"public_key_base64url":"${KEY}","not_before":1767225600000}]`,
      "signing keys file: entry 0 'not_before' must be an RFC 3339 string or null",
    ],
    [
      'non-Ed25519 JWK',
      '{"keys":[{"kty":"EC","crv":"P-256","x":"abc"}]}',
      'signing keys file: keys[0] is not an Ed25519 (OKP) JWK',
    ],
    [
      'JWK without x',
      '{"keys":[{"kty":"OKP","crv":"Ed25519"}]}',
      "signing keys file: keys[0] has no string 'x'",
    ],
  ])('rejects %s', (_label, text, message) => {
    expect(() => parseSigningKeysFile(text)).toThrow(new Error(message));
  });

  // Entry contents are validated here, so a malformed file is a usage error
  // (exit 2) rather than an exception out of verifyBundle (exit 1).
  it.each([
    [
      'a not_before that is not a date',
      `[{"public_key_base64url":"${KEY}","not_before":"yesterday"}]`,
      "signing keys file: entry 0 'not_before' is not an RFC 3339 instant with 'Z' or a numeric offset (for example 2026-01-01T00:00:00Z): yesterday",
    ],
    [
      'a not_after with no timezone',
      `[{"public_key_base64url":"${KEY}"},{"public_key_base64url":"${KEY}","not_after":"2026-06-01T00:00:00"}]`,
      "signing keys file: entry 1 'not_after' is not an RFC 3339 instant with 'Z' or a numeric offset (for example 2026-01-01T00:00:00Z): 2026-06-01T00:00:00",
    ],
    [
      'a not_after earlier than not_before',
      `[{"public_key_base64url":"${KEY}","not_before":"2026-06-01T00:00:00Z","not_after":"2026-01-01T00:00:00Z"}]`,
      "signing keys file: entry 0 'not_after' is earlier than 'not_before'",
    ],
    [
      'a public key that is too short',
      '[{"public_key_base64url":"AAAA"}]',
      "signing keys file: entry 0 'public_key_base64url' is not a 32-byte Ed25519 public key (43 unpadded base64url characters)",
    ],
    [
      'a public key that is too long',
      `[{"public_key_base64url":"${KEY}AA"}]`,
      "signing keys file: entry 0 'public_key_base64url' is not a 32-byte Ed25519 public key (43 unpadded base64url characters)",
    ],
    [
      'a public key in padded standard base64',
      `[{"public_key_base64url":"${KEY}="}]`,
      "signing keys file: entry 0 'public_key_base64url' is not a 32-byte Ed25519 public key (43 unpadded base64url characters)",
    ],
    [
      'a JWK whose x is not 32 bytes',
      '{"keys":[{"kty":"OKP","crv":"Ed25519","x":"abc"}]}',
      "signing keys file: keys[0] 'x' is not a 32-byte Ed25519 public key (43 unpadded base64url characters)",
    ],
  ])('rejects %s', (_label, text, message) => {
    expect(() => parseSigningKeysFile(text)).toThrow(new Error(message));
  });

  describe('JWK Set status', () => {
    const jwk = (extra: Record<string, unknown>) => ({ kty: 'OKP', crv: 'Ed25519', x: KEY, ...extra });

    it('rejects the whole file when a key is not active, naming it by kid', () => {
      const text = JSON.stringify({
        keys: [
          jwk({ kid: 'i49Lt9OxooyeuOyg', status: 'active' }),
          jwk({ kid: 'MYTe3_KS3x8ZB49Q', status: 'retired' }),
        ],
      });
      expect(() => parseSigningKeysFile(text)).toThrow(
        new Error(
          "signing keys file: keys[1] (kid 'MYTe3_KS3x8ZB49Q') has status \"retired\", not 'active'. " +
            'A JWK Set carries no validity window, so a key that is not active cannot be ' +
            'loaded from it: list the keys in the native array format instead, giving this ' +
            "key an explicit 'not_after'",
        ),
      );
    });

    it('names the key by position when it has no kid', () => {
      const text = JSON.stringify({ keys: [jwk({ status: 'revoked' })] });
      expect(() => parseSigningKeysFile(text)).toThrow(
        /^signing keys file: keys\[0\] has status "revoked", not 'active'\. .*native array format.*'not_after'$/,
      );
    });

    it.each([
      ['a different case', 'Active'],
      ['an empty string', ''],
      ['null', null],
      ['a boolean', true],
    ])('treats a status of %s as not active', (_label, status) => {
      const text = JSON.stringify({ keys: [jwk({ kid: 'k1', status })] });
      expect(() => parseSigningKeysFile(text)).toThrow(/keys\[0\] \(kid 'k1'\) has status .*, not 'active'/);
    });

    it('accepts keys that say active or say nothing', () => {
      const text = JSON.stringify({ keys: [jwk({ status: 'active' }), jwk({})] });
      expect(parseSigningKeysFile(text)).toEqual([{ publicKeyBase64Url: KEY }, { publicKeyBase64Url: KEY }]);
    });
  });

  it('the committed fixtures file matches FIXTURES_SIGNING_KEYS and verifies the pass vectors', async () => {
    const text = await readFile(resolve(SPEC_DIR, 'fixtures-trust-anchors', 'signing-keys.json'), 'utf8');
    const keys = parseSigningKeysFile(text);
    expect(keys).toEqual(
      FIXTURES_SIGNING_KEYS.map((k) => {
        const out: Record<string, unknown> = { publicKeyBase64Url: k.publicKeyBase64Url };
        if (k.notBefore) out['notBefore'] = k.notBefore;
        if (k.notAfter) out['notAfter'] = k.notAfter;
        return out;
      }),
    );

    const bundle = JSON.parse(
      await readFile(resolve(SPEC_DIR, 'test-vectors', 'tier2-pass.json'), 'utf8'),
    ) as VerificationBundle;
    expect((await verifyBundle(bundle, { signingKeys: keys })).verdict).toBe('pass');
  });
});
