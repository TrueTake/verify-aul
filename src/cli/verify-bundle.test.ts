/**
 * CLI integration tests for the `bundle` subcommand.
 *
 * Tests verify CLI behavior (argv parsing, exit codes, formatting, flag
 * handling) using a mocked verifyBundle. The verifier math is Unit 1's job.
 *
 * Strategy: import the handler function directly and stub process.exit /
 * process.stdout to capture output + exit codes without spawning subprocesses.
 */

import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = resolve(__dirname, 'fixtures');
const SPEC_VECTORS_DIR = resolve(__dirname, '..', '..', 'spec', 'test-vectors');

// ---------------------------------------------------------------------------
// Mock verifyBundle before importing the handler
// ---------------------------------------------------------------------------

vi.mock('../core.js', () => ({
  verifyBundle: vi.fn(),
}));

// Pass-through, so one test can grow a file between its stat and its read.
vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>();
  return { ...actual, stat: vi.fn(actual.stat) };
});

import { FIXTURES_SIGNING_KEYS } from '../../spec/fixtures-trust-anchors/signing-keys.js';
import { verifyBundle } from '../core.js';
import type { VerificationResult } from '../types.js';
import { captureRun } from './__test-utils__/capture-run.js';
import { MAX_INPUT_FILE_BYTES } from './read-capped-file.js';
import type { JsonReport } from './report.js';
import { runBundleCommand } from './verify-bundle.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const PASS_RESULT: VerificationResult = {
  verdict: 'pass',
  rpc_endpoint_used: 'https://api.mainnet-beta.solana.com',
  checks: [
    { check: 'bundle_schema_version', status: 'pass', details: 'supported (1)' },
    { check: 'canonical_recompute', status: 'pass', details: 'hash matches' },
    { check: 'server_signature', status: 'pass', details: 'Ed25519 verified' },
    { check: 'merkle_inclusion', status: 'pass', details: 'root reconstructed' },
  ],
};

const FAIL_RESULT: VerificationResult = {
  verdict: 'fail',
  rpc_endpoint_used: 'https://api.mainnet-beta.solana.com',
  checks: [
    { check: 'bundle_schema_version', status: 'pass' },
    {
      check: 'canonical_recompute',
      status: 'fail',
      details: 'hash mismatch: recomputed abc123, bundle has def456',
    },
  ],
};

const PARTIAL_RESULT: VerificationResult = {
  verdict: 'partial',
  rpc_endpoint_used: 'https://api.mainnet-beta.solana.com',
  checks: [
    { check: 'bundle_schema_version', status: 'pass' },
    { check: 'merkle_inclusion', status: 'pass' },
  ],
};

/**
 * A file of exactly `size` bytes: `json` is `{}` padded with spaces, `garbage`
 * does not parse.
 */
async function writeSizedFile(dir: string, size: number, kind: 'json' | 'garbage'): Promise<string> {
  const buf = Buffer.alloc(size, kind === 'json' ? ' ' : 'x');
  if (kind === 'json') {
    buf.write('{', 0);
    buf.write('}', size - 1);
  }
  const path = join(dir, 'bundle.json');
  await writeFile(path, buf);
  return path;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('verify-bundle CLI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // Reset, not just clear: one test installs the real verifier as the
    // mock's implementation, which must not leak into the next.
    vi.mocked(verifyBundle).mockReset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('Happy path — Tier 2 bundle', () => {
    it('exit 0 when verdict is pass', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);

      const result = await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-pass.json'),
          json: false,
          verbose: false,
        }),
      );

      expect(result.exitCode).toBe(0);
      expect(result.stdout).toContain('PASS');
      expect(result.stdout).toContain('bundle_schema_version');
      expect(result.stderr).toBe('');
    });

    it('outputs AUL Verification Report header for bundle subcommand', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);

      const result = await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-pass.json'),
          json: false,
          verbose: false,
        }),
      );

      expect(result.stdout).toContain('AUL Verification Report — bundle');
      expect(result.stdout).toContain('Checks:');
    });
  });

  describe('--json flag', () => {
    it('outputs JSON-parseable stdout', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);

      const result = await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-pass.json'),
          json: true,
          verbose: false,
        }),
      );

      expect(result.exitCode).toBe(0);

      const parsed = JSON.parse(result.stdout);
      expect(parsed.subcommand).toBe('bundle');
      expect(parsed.verdict).toBe('pass');
      expect(parsed.rpc_endpoint_used).toBe('https://api.mainnet-beta.solana.com');
      expect(Array.isArray(parsed.checks)).toBe(true);
    });

    it('JSON includes input path', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);
      const filePath = resolve(FIXTURES_DIR, 'tier2-bundle-pass.json');

      const result = await captureRun(() =>
        runBundleCommand({ filePath, json: true, verbose: false }),
      );

      const parsed = JSON.parse(result.stdout);
      expect(parsed.input).toBe(filePath);
    });

    it('JSON and text output carry the producer claims, unshortened', async () => {
      const note =
        "Unsigned claims made by the bundle's producer, not covered by the ledger signature: the bundle names the anchor providers tsa_freetsa, solana and reports no failed providers in partial_anchors_reason. Only the anchor checks listed are verified; the verdict does not show that any particular provider anchored this bundle.";
      const producer_claims = {
        providers: ['tsa_freetsa', 'solana'],
        partial_anchors_reason: [],
        note,
      };
      vi.mocked(verifyBundle).mockResolvedValue({ ...PASS_RESULT, producer_claims });
      const filePath = resolve(FIXTURES_DIR, 'tier2-bundle-pass.json');

      const json = await captureRun(() => runBundleCommand({ filePath, json: true, verbose: false }));
      const parsed = JSON.parse(json.stdout) as JsonReport;
      expect(parsed.producer_claims).toEqual(producer_claims);

      const text = await captureRun(() => runBundleCommand({ filePath, json: false, verbose: false }));
      expect(text.stdout).toContain('Producer claims (unsigned):');
      expect(text.stdout).toContain(`  ${note}`);
    });

    it('JSON omits producer_claims when the verifier set none', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);
      const filePath = resolve(FIXTURES_DIR, 'tier2-bundle-pass.json');

      const result = await captureRun(() => runBundleCommand({ filePath, json: true, verbose: false }));
      expect(JSON.parse(result.stdout)).not.toHaveProperty('producer_claims');
    });
  });

  describe('Tampered fixture → exit 1', () => {
    it('exits 1 when verdict is fail', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(FAIL_RESULT);

      const result = await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-tampered.json'),
          json: false,
          verbose: false,
        }),
      );

      expect(result.exitCode).toBe(1);
      expect(result.stdout).toContain('FAIL');
    });

    it('names the failing check in text output', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(FAIL_RESULT);

      const result = await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-tampered.json'),
          json: false,
          verbose: false,
        }),
      );

      expect(result.stdout).toContain('canonical_recompute');
    });
  });

  describe('Partial verdict → exit 1', () => {
    it('exits 1 for partial verdict (not fully verified)', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PARTIAL_RESULT);

      const result = await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-pass.json'),
          json: false,
          verbose: false,
        }),
      );

      expect(result.exitCode).toBe(1);
      expect(result.stdout).toContain('PARTIAL');
    });
  });

  describe('Missing input file → exit 2', () => {
    it('exits 2 with usage hint when file is not found', async () => {
      const result = await captureRun(() =>
        runBundleCommand({
          filePath: '/nonexistent/path/bundle.json',
          json: false,
          verbose: false,
        }),
      );

      expect(result.exitCode).toBe(2);
      expect(result.stderr).toContain('Error');
      expect(result.stderr).toContain('could not stat bundle file');
      expect(result.stderr).toContain('Usage');
    });
  });

  describe('Malformed JSON → exit 2', () => {
    it('exits 2 when file is not valid JSON', async () => {
      // Create a temp file with invalid JSON content using the fixtures approach
      // We'll write inline by creating a file in the OS tmp dir
      const { writeFile, unlink } = await import('node:fs/promises');
      const { tmpdir } = await import('node:os');
      const { join } = await import('node:path');
      const tmpFile = join(tmpdir(), 'verify-aul-test-malformed.json');

      await writeFile(tmpFile, '{ this is not json }', 'utf-8');

      try {
        const result = await captureRun(() =>
          runBundleCommand({ filePath: tmpFile, json: false, verbose: false }),
        );

        expect(result.exitCode).toBe(2);
        expect(result.stderr).toContain('not valid JSON');
      } finally {
        await unlink(tmpFile).catch(() => undefined);
      }
    });
  });

  describe('Unsupported bundle schema version → exit 1', () => {
    it('exits 1 and mentions unsupported bundle version', async () => {
      const UNSUPPORTED_RESULT: VerificationResult = {
        verdict: 'fail',
        rpc_endpoint_used: 'https://api.mainnet-beta.solana.com',
        checks: [
          {
            check: 'bundle_schema_version',
            status: 'fail',
            details: 'unsupported bundle version: 99',
          },
        ],
      };
      vi.mocked(verifyBundle).mockResolvedValue(UNSUPPORTED_RESULT);

      const result = await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'unsupported-version.json'),
          json: false,
          verbose: false,
        }),
      );

      expect(result.exitCode).toBe(1);
      expect(result.stdout).toContain('unsupported bundle version');
    });
  });

  describe('--trust-anchors flag', () => {
    it('passes trust anchor DER bytes to verifyBundle', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);

      // Use the FreeTSA PEM from core.ts as a stand-in test cert
      const testPem = `-----BEGIN CERTIFICATE-----
MIIFMTCCBBmgAwIBAgIQCqEl1tYyG35B5AXaNpfCFTANBgkqhkiG9w0BAQsFADBl
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSQwIgYDVQQDExtEaWdpQ2VydCBBc3N1cmVkIElEIFJv
b3QgQ0EwHhcNMTYwMTA3MTIwMDAwWhcNMzEwMTA3MTIwMDAwWjByMQswCQYDVQQG
-----END CERTIFICATE-----`;

      const { writeFile, unlink } = await import('node:fs/promises');
      const { tmpdir } = await import('node:os');
      const { join } = await import('node:path');
      const tmpPem = join(tmpdir(), 'verify-aul-test-trust-anchors.pem');

      await writeFile(tmpPem, testPem, 'utf-8');

      try {
        await captureRun(() =>
          runBundleCommand({
            filePath: resolve(FIXTURES_DIR, 'tier2-bundle-pass.json'),
            trustAnchorsDer: [new Uint8Array([0x30, 0x82])], // fake DER stub
            json: false,
            verbose: false,
          }),
        );

        // Verify that verifyBundle was called with trustAnchors in options
        expect(vi.mocked(verifyBundle)).toHaveBeenCalledWith(
          expect.any(Object),
          expect.objectContaining({ trustAnchors: expect.any(Array) }),
        );
      } finally {
        await unlink(tmpPem).catch(() => undefined);
      }
    });
  });

  describe('--solana-rpc flag', () => {
    it('passes custom solanaRpcUrl to verifyBundle', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);
      const customRpc = 'https://api.devnet.solana.com';

      await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-pass.json'),
          solanaRpcUrl: customRpc,
          json: false,
          verbose: false,
        }),
      );

      expect(vi.mocked(verifyBundle)).toHaveBeenCalledWith(
        expect.any(Object),
        expect.objectContaining({ solanaRpcUrl: customRpc }),
      );
    });
  });

  describe('--signing-keys / --solana-anchor-wallets', () => {
    it('passes signingKeys and solanaAnchorWallets to verifyBundle', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);

      await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-pass.json'),
          signingKeys: FIXTURES_SIGNING_KEYS,
          solanaAnchorWallets: ['9HMQ9a8UJ7UQz99rjAkC57R31VenLNkktMTqy5DgP11o'],
          json: false,
          verbose: false,
        }),
      );

      expect(vi.mocked(verifyBundle)).toHaveBeenCalledWith(expect.any(Object), {
        signingKeys: FIXTURES_SIGNING_KEYS,
        solanaAnchorWallets: ['9HMQ9a8UJ7UQz99rjAkC57R31VenLNkktMTqy5DgP11o'],
      });
    });

    it('passes neither when not given (or given empty)', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);

      await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-pass.json'),
          signingKeys: [],
          solanaAnchorWallets: [],
          json: false,
          verbose: false,
        }),
      );

      expect(vi.mocked(verifyBundle)).toHaveBeenCalledWith(expect.any(Object), {});
    });

    // The real verifier, on a reference vector signed by a fixtures key: the
    // keys reaching verifyBundle is the difference between pass and fail.
    it('a fixtures-signed bundle passes with the fixtures keys and fails on server_signature without', async () => {
      const actual = await vi.importActual<typeof import('../core.js')>('../core.js');
      vi.mocked(verifyBundle).mockImplementation(actual.verifyBundle);
      const filePath = resolve(SPEC_VECTORS_DIR, 'tier2-pass.json');

      const withKeys = await captureRun(() =>
        runBundleCommand({ filePath, signingKeys: FIXTURES_SIGNING_KEYS, json: true, verbose: false }),
      );
      expect(withKeys.exitCode).toBe(0);
      const passed = JSON.parse(withKeys.stdout) as JsonReport;
      expect(passed.verdict).toBe('pass');
      expect(passed.checks.find((c) => c.check === 'server_signature')?.status).toBe('pass');

      const withoutKeys = await captureRun(() =>
        runBundleCommand({ filePath, json: true, verbose: false }),
      );
      expect(withoutKeys.exitCode).toBe(1);
      const failed = JSON.parse(withoutKeys.stdout) as JsonReport;
      expect(failed.verdict).toBe('fail');
      expect(failed.checks.filter((c) => c.status === 'fail').map((c) => c.check)).toEqual([
        'server_signature',
      ]);
    });
  });

  describe('--verbose flag', () => {
    it('includes full details in text output', async () => {
      const longDetails = 'a'.repeat(120);
      const resultWithLongDetails: VerificationResult = {
        verdict: 'pass',
        rpc_endpoint_used: 'https://api.mainnet-beta.solana.com',
        checks: [{ check: 'bundle_schema_version', status: 'pass', details: longDetails }],
      };
      vi.mocked(verifyBundle).mockResolvedValue(resultWithLongDetails);

      const verboseResult = await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-pass.json'),
          json: false,
          verbose: true,
        }),
      );

      // With verbose, the full details should appear (not truncated)
      expect(verboseResult.stdout).toContain(longDetails);
    });

    it('truncates long details without --verbose', async () => {
      const longDetails = 'a'.repeat(120);
      const resultWithLongDetails: VerificationResult = {
        verdict: 'pass',
        rpc_endpoint_used: 'https://api.mainnet-beta.solana.com',
        checks: [{ check: 'bundle_schema_version', status: 'pass', details: longDetails }],
      };
      vi.mocked(verifyBundle).mockResolvedValue(resultWithLongDetails);

      const nonVerboseResult = await captureRun(() =>
        runBundleCommand({
          filePath: resolve(FIXTURES_DIR, 'tier2-bundle-pass.json'),
          json: false,
          verbose: false,
        }),
      );

      // Without verbose, long details get truncated with '...'
      expect(nonVerboseResult.stdout).toContain('...');
      expect(nonVerboseResult.stdout).not.toContain(longDetails);
    });
  });

  describe('verifyBundle is called with parsed bundle', () => {
    it('reads and parses the bundle file before calling verifyBundle', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);
      const filePath = resolve(FIXTURES_DIR, 'tier2-bundle-pass.json');

      await captureRun(() => runBundleCommand({ filePath, json: false, verbose: false }));

      // Read the fixture to get the expected bundle shape
      const raw = await readFile(filePath, 'utf-8');
      const expected = JSON.parse(raw);

      expect(vi.mocked(verifyBundle)).toHaveBeenCalledWith(
        expect.objectContaining({ bundle_schema_version: expected.bundle_schema_version }),
        expect.anything(),
      );
    });
  });

  describe('10 MB input cap', () => {
    let dir: string;

    beforeEach(async () => {
      dir = await mkdtemp(join(tmpdir(), 'verify-aul-cap-'));
    });

    afterEach(async () => {
      await rm(dir, { recursive: true, force: true });
    });

    const run = (filePath: string) =>
      captureRun(() => runBundleCommand({ filePath, json: false, verbose: false }));

    it.each([
      ['just under', 10_485_759],
      ['exactly at', 10_485_760],
    ])('accepts a file %s the limit (%i bytes)', async (_name, size) => {
      expect(MAX_INPUT_FILE_BYTES).toBe(10_485_760);
      vi.mocked(verifyBundle).mockResolvedValue(PASS_RESULT);

      const result = await run(await writeSizedFile(dir, size, 'json'));

      expect(result.exitCode).toBe(0);
      expect(result.stderr).toBe('');
      expect(verifyBundle).toHaveBeenCalledTimes(1);
    });

    it('refuses a file just over the limit before parsing it', async () => {
      const result = await run(await writeSizedFile(dir, 10_485_761, 'garbage'));

      expect(result.exitCode).toBe(2);
      expect(result.stderr).toContain('bundle file exceeds 10 MB cap (10485761 bytes)');
      expect(result.stderr).toContain('Usage');
      expect(result.stderr).not.toContain('not valid JSON');
      expect(verifyBundle).not.toHaveBeenCalled();
    });

    it('refuses a file that grows past the limit after its size is checked', async () => {
      const filePath = await writeSizedFile(dir, 10_485_760, 'json');
      const actual = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises');
      vi.mocked(stat).mockImplementationOnce(async (path) => {
        const stats = await actual.stat(path);
        await actual.appendFile(path, '  ');
        return stats;
      });

      const result = await run(filePath);

      expect(stat).toHaveBeenCalledTimes(1);
      expect(result.exitCode).toBe(2);
      expect(result.stderr).toContain(
        'bundle file exceeds 10 MB cap (more than 10485760 bytes read)',
      );
      expect(result.stderr).toContain('Usage');
      expect(verifyBundle).not.toHaveBeenCalled();
    });
  });
});
