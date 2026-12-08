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

  it.each([
    ['not JSON', '{nope'],
    ['wrong top-level shape', '{"public_key_base64url":"x"}'],
    ['empty array', '[]'],
    ['empty JWK Set', '{"keys":[]}'],
    ['entry without a key', '[{"not_before":"2026-01-01T00:00:00Z"}]'],
    ['non-string window', `[{"public_key_base64url":"${KEY}","not_after":5}]`],
    ['non-Ed25519 JWK', '{"keys":[{"kty":"EC","crv":"P-256","x":"abc"}]}'],
    ['JWK without x', '{"keys":[{"kty":"OKP","crv":"Ed25519"}]}'],
  ])('rejects %s', (_label, text) => {
    expect(() => parseSigningKeysFile(text)).toThrow(/signing keys file/);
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
