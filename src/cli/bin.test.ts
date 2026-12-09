/**
 * Tests through the CLI entry point (`bin.ts`): argv parsing, the files the
 * flags name, and what reaches the verifier.
 *
 * `bin.ts` runs `main()` on import and reads `process.argv`, so it is run as
 * a child process (through tsx, as `npm run` scripts do) rather than
 * imported. Nothing is mocked: the bundles are the TSA-anchored reference
 * vectors, which verify offline, signed by the fixtures keys in
 * `spec/fixtures-trust-anchors/signing-keys.json`.
 */

import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..', '..');
const BIN = resolve(__dirname, 'bin.ts');
const VECTORS = resolve(ROOT, 'spec', 'test-vectors');
const TIER1 = resolve(VECTORS, 'tier1-pass.json');
const TIER2 = resolve(VECTORS, 'tier2-pass.json');
const DISCLOSURE = resolve(VECTORS, 'field-commitment-binding.json');
const FIXTURES_KEYS = resolve(ROOT, 'spec', 'fixtures-trust-anchors', 'signing-keys.json');
const FIXTURES_ACTIVE_KEY = 'iPnddOPSNoAsOLvYOaPMHVoQmNiem2_GntTyXFC2kWE';

/** Two well-formed addresses (public): TrueTake's mainnet wallet and the system program. */
const WALLET_A = '9HMQ9a8UJ7UQz99rjAkC57R31VenLNkktMTqy5DgP11o';
const WALLET_B = '11111111111111111111111111111111';

/** A child process is slow to start; the default 5 s is too tight on a loaded CI runner. */
const TIMEOUT = 30_000;

interface BinResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

function runBin(...args: string[]): Promise<BinResult> {
  return new Promise((done) => {
    execFile(
      process.execPath,
      ['--import', 'tsx', BIN, ...args],
      // NODE_NO_WARNINGS: stderr is asserted exactly, and a loader or
      // deprecation warning from some Node version is not what is under test.
      { cwd: ROOT, timeout: TIMEOUT - 2_000, env: { ...process.env, NODE_NO_WARNINGS: '1' } },
      (error, stdout, stderr) => {
        const code = error === null ? 0 : typeof error.code === 'number' ? error.code : null;
        done({ code, stdout, stderr });
      },
    );
  });
}

interface Report {
  verdict: string;
  bundle_verdict?: string;
  checks?: { check: string; status: string; details?: string }[];
}

const report = (result: BinResult): Report => JSON.parse(result.stdout) as Report;
const checkOf = (result: BinResult, name: string) =>
  report(result).checks?.find((c) => c.check === name);

let dir: string;
const tmp = (name: string) => join(dir, name);

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'verify-aul-bin-'));
});
afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// --signing-keys
// ---------------------------------------------------------------------------

describe('verify-aul --signing-keys', () => {
  it(
    'without it, a fixtures-signed bundle fails on server_signature (exit 1)',
    async () => {
      const result = await runBin('bundle', TIER2, '--json');
      expect(result.code).toBe(1);
      expect(report(result).verdict).toBe('fail');
      expect(checkOf(result, 'server_signature')?.status).toBe('fail');
    },
    TIMEOUT,
  );

  it(
    '`--signing-keys <path>` loads the file and forwards the keys (bundle)',
    async () => {
      const result = await runBin('bundle', TIER2, '--signing-keys', FIXTURES_KEYS, '--json');
      expect(result.stderr).toBe('');
      expect(result.code).toBe(0);
      expect(report(result).verdict).toBe('pass');
      expect(checkOf(result, 'server_signature')).toMatchObject({
        status: 'pass',
        details: expect.stringContaining('caller-supplied'),
      });
    },
    TIMEOUT,
  );

  it(
    '`--signing-keys=<path>` does the same (proof)',
    async () => {
      const result = await runBin('proof', TIER1, `--signing-keys=${FIXTURES_KEYS}`, '--json');
      expect(result.stderr).toBe('');
      expect(result.code).toBe(0);
      expect(report(result).verdict).toBe('pass');
      expect(checkOf(result, 'server_signature')?.status).toBe('pass');
    },
    TIMEOUT,
  );

  it(
    'forwards the keys to verify-field',
    async () => {
      const args = ['verify-field', '--bundle', TIER2, '--disclosure', DISCLOSURE, '--json'];
      const candidate = ['--candidate', 'alice@example.com'];

      // tier2-pass has no event.metadata.event_root, so the field verdict is
      // `error` either way; what the keys change is the bundle verdict.
      const without = await runBin(...args, ...candidate);
      expect(without.code).toBe(1);
      expect(report(without).bundle_verdict).toBe('fail');

      const withKeys = await runBin(...args, ...candidate, '--signing-keys', FIXTURES_KEYS);
      expect(withKeys.code).toBe(1);
      expect(report(withKeys).bundle_verdict).toBe('pass');
    },
    TIMEOUT,
  );

  it(
    'accepts a JWK Set file',
    async () => {
      const path = tmp('jwks.json');
      await writeFile(
        path,
        JSON.stringify({
          keys: [{ kty: 'OKP', crv: 'Ed25519', x: FIXTURES_ACTIVE_KEY, status: 'active' }],
        }),
      );
      const result = await runBin('bundle', TIER2, '--signing-keys', path, '--json');
      expect(result.code).toBe(0);
      expect(report(result).verdict).toBe('pass');
    },
    TIMEOUT,
  );

  it(
    'exits 2 when the flag has no argument',
    async () => {
      const result = await runBin('bundle', TIER2, '--signing-keys');
      expect(result.code).toBe(2);
      expect(result.stderr).toBe('Error: --signing-keys requires a path argument\n');
      expect(result.stdout).toBe('');
    },
    TIMEOUT,
  );

  it(
    'exits 2 when the file cannot be read',
    async () => {
      const result = await runBin('bundle', TIER2, '--signing-keys', tmp('does-not-exist.json'));
      expect(result.code).toBe(2);
      expect(result.stderr).toMatch(/^Error: could not read signing keys file: .*ENOENT/);
      expect(result.stdout).toBe('');
    },
    TIMEOUT,
  );

  it(
    'exits 2 when the file is not JSON, naming the file',
    async () => {
      const path = tmp('not-json.json');
      await writeFile(path, '{nope');
      for (const flag of [['--signing-keys', path], [`--signing-keys=${path}`]]) {
        const result = await runBin('bundle', TIER2, ...flag);
        expect(result.code).toBe(2);
        expect(result.stderr).toBe(`Error: signing keys file is not valid JSON (${path})\n`);
        expect(result.stdout).toBe('');
      }
    },
    TIMEOUT,
  );

  it(
    'exits 2 — not 1, the code for a fail verdict — when an entry is malformed',
    async () => {
      const cases: [string, unknown, RegExp][] = [
        [
          'bad-date.json',
          [{ public_key_base64url: FIXTURES_ACTIVE_KEY, not_before: 'yesterday' }],
          /entry 0 'not_before' is not an RFC 3339 instant/,
        ],
        [
          'bad-key.json',
          [{ public_key_base64url: 'AAAA' }],
          /entry 0 'public_key_base64url' is not a 32-byte Ed25519 public key/,
        ],
        [
          'retired-jwk.json',
          { keys: [{ kty: 'OKP', crv: 'Ed25519', x: FIXTURES_ACTIVE_KEY, kid: 'k1', status: 'retired' }] },
          /keys\[0\] \(kid 'k1'\) has status "retired"/,
        ],
      ];
      for (const [name, content, message] of cases) {
        await writeFile(tmp(name), JSON.stringify(content));
        const result = await runBin('bundle', TIER2, '--signing-keys', tmp(name), '--json');
        expect(result.code, name).toBe(2);
        expect(result.stderr, name).toMatch(message);
        expect(result.stdout, name).toBe('');
      }
    },
    TIMEOUT,
  );
});

// ---------------------------------------------------------------------------
// --solana-anchor-wallets
// ---------------------------------------------------------------------------

describe('verify-aul --solana-anchor-wallets', () => {
  // The vectors carry TSA anchors only. Naming the ledger's wallets holds the
  // bundle to them, so with the flag forwarded the verdict is capped at
  // `partial` (no Solana anchor from a named wallet) where it was `pass`.

  it(
    '`--solana-anchor-wallets <addr>` is forwarded (proof)',
    async () => {
      const result = await runBin(
        ...['proof', TIER1, '--signing-keys', FIXTURES_KEYS, '--json'],
        ...['--solana-anchor-wallets', WALLET_A],
      );
      expect(result.stderr).toBe('');
      expect(result.code).toBe(1);
      expect(report(result).verdict).toBe('partial');
      expect(checkOf(result, 'issuer_anchor')?.status).toBe('skip');
      expect(report(result).checks?.filter((c) => c.status === 'fail')).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    '`--solana-anchor-wallets=<addr,addr>` is forwarded (bundle)',
    async () => {
      const result = await runBin(
        ...['bundle', TIER2, '--signing-keys', FIXTURES_KEYS, '--json'],
        `--solana-anchor-wallets=${WALLET_A},${WALLET_B}`,
      );
      expect(result.stderr).toBe('');
      expect(result.code).toBe(1);
      expect(report(result).verdict).toBe('partial');
      expect(checkOf(result, 'issuer_anchor')?.status).toBe('skip');
    },
    TIMEOUT,
  );

  it(
    'is forwarded to verify-field',
    async () => {
      const result = await runBin(
        ...['verify-field', '--bundle', TIER2, '--disclosure', DISCLOSURE, '--json'],
        ...['--candidate', 'alice@example.com', '--signing-keys', FIXTURES_KEYS],
        ...['--solana-anchor-wallets', WALLET_A],
      );
      expect(result.code).toBe(1);
      expect(report(result).bundle_verdict).toBe('partial');
    },
    TIMEOUT,
  );

  it(
    'changes nothing for a bundle not verified by a supplied key',
    async () => {
      const result = await runBin('bundle', TIER2, '--json', '--solana-anchor-wallets', WALLET_A);
      expect(result.code).toBe(1);
      expect(report(result).verdict).toBe('fail');
      expect(checkOf(result, 'server_signature')?.status).toBe('fail');
    },
    TIMEOUT,
  );

  it(
    'exits 2 when the flag has no argument',
    async () => {
      const result = await runBin('bundle', TIER2, '--solana-anchor-wallets');
      expect(result.code).toBe(2);
      expect(result.stderr).toBe(
        'Error: --solana-anchor-wallets requires a comma-separated list of addresses\n',
      );
    },
    TIMEOUT,
  );

  it(
    'exits 2 on anything that is not base58 decoding to 32 bytes, in either flag form',
    async () => {
      const bad: [string, string][] = [
        ['not base58', '0OIl0OIl0OIl0OIl0OIl0OIl0OIl0OIl'],
        ['too few bytes', '1111'],
        ['a 64-byte signature, not an address', '5'.repeat(88)],
        ['one character too long', `${WALLET_A}1`],
        ['an empty value', ''],
        ['a trailing comma', `${WALLET_A},`],
        ['a bad second entry', `${WALLET_A},nope`],
      ];
      for (const [label, value] of bad) {
        for (const flag of [['--solana-anchor-wallets', value], [`--solana-anchor-wallets=${value}`]]) {
          const result = await runBin('bundle', TIER2, '--signing-keys', FIXTURES_KEYS, ...flag);
          expect(result.code, label).toBe(2);
          expect(result.stderr, label).toMatch(
            /^Error: --solana-anchor-wallets: ".*" is not a Solana address \(base58, decoding to 32 bytes\)/,
          );
          expect(result.stdout, label).toBe('');
        }
      }
    },
    2 * TIMEOUT,
  );

  it(
    'is documented in --help, for every subcommand',
    async () => {
      for (const subcommand of ['bundle', 'proof', 'verify-field']) {
        const result = await runBin(subcommand, '--help');
        expect(result.code).toBe(0);
        expect(result.stdout).toContain('--solana-anchor-wallets <addr[,addr...]>');
        expect(result.stdout).toContain('--signing-keys <path>');
      }
    },
    TIMEOUT,
  );
});
