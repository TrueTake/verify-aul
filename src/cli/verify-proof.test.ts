/**
 * CLI integration tests for the `proof` subcommand.
 *
 * Tests verify CLI behavior using a mocked verifyBundle. The verifier math
 * is Unit 1's job.
 *
 * Tier 1 proofs are structurally distinguished from Tier 2 bundles by the
 * absence of event / server_signature fields — the verifier core handles
 * this automatically. The CLI subcommand only affects the report label.
 */

import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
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
import { runProofCommand } from './verify-proof.js';

// ---------------------------------------------------------------------------
// Result fixtures
// ---------------------------------------------------------------------------

/** Tier 1: no canonical_recompute or server_signature checks */
const TIER1_PASS_RESULT: VerificationResult = {
  verdict: 'pass',
  rpc_endpoint_used: 'https://api.mainnet-beta.solana.com',
  checks: [
    { check: 'bundle_schema_version', status: 'pass', details: 'supported (1)' },
    { check: 'merkle_inclusion', status: 'pass', details: 'root reconstructed from 0 siblings' },
  ],
};

const TIER1_FAIL_RESULT: VerificationResult = {
  verdict: 'fail',
  rpc_endpoint_used: 'https://api.mainnet-beta.solana.com',
  checks: [
    { check: 'bundle_schema_version', status: 'pass' },
    {
      check: 'merkle_inclusion',
      status: 'fail',
      details: 'event hash abc123... not included in Merkle root def456...',
    },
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
  const path = join(dir, 'proof.json');
  await writeFile(path, buf);
  return path;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('verify-proof CLI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // Reset, not just clear: one test installs the real verifier as the
    // mock's implementation, which must not leak into the next.
    vi.mocked(verifyBundle).mockReset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('Happy path — Tier 1 proof', () => {
    it('exits 0 when verdict is pass', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_PASS_RESULT);

      const result = await captureRun(() =>
        runProofCommand({
          filePath: resolve(FIXTURES_DIR, 'tier1-proof-pass.json'),
          json: false,
          verbose: false,
        }),
      );

      expect(result.exitCode).toBe(0);
      expect(result.stdout).toContain('PASS');
      expect(result.stderr).toBe('');
    });

    it('uses "proof" as the subcommand label in the report', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_PASS_RESULT);

      const result = await captureRun(() =>
        runProofCommand({
          filePath: resolve(FIXTURES_DIR, 'tier1-proof-pass.json'),
          json: false,
          verbose: false,
        }),
      );

      expect(result.stdout).toContain('AUL Verification Report — proof');
    });

    it('does NOT include canonical_recompute or server_signature checks for Tier 1', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_PASS_RESULT);

      const result = await captureRun(() =>
        runProofCommand({
          filePath: resolve(FIXTURES_DIR, 'tier1-proof-pass.json'),
          json: false,
          verbose: false,
        }),
      );

      // Tier 1 pass result has no canonical/server checks
      expect(result.stdout).not.toContain('canonical_recompute');
      expect(result.stdout).not.toContain('server_signature');
      expect(result.stdout).toContain('merkle_inclusion');
    });
  });

  describe('--json flag', () => {
    it('outputs JSON-parseable stdout', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_PASS_RESULT);

      const result = await captureRun(() =>
        runProofCommand({
          filePath: resolve(FIXTURES_DIR, 'tier1-proof-pass.json'),
          json: true,
          verbose: false,
        }),
      );

      expect(result.exitCode).toBe(0);

      const parsed = JSON.parse(result.stdout);
      expect(parsed.subcommand).toBe('proof');
      expect(parsed.verdict).toBe('pass');
      expect(Array.isArray(parsed.checks)).toBe(true);
    });

    it('JSON does not contain canonical_recompute or server_signature for Tier 1', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_PASS_RESULT);

      const result = await captureRun(() =>
        runProofCommand({
          filePath: resolve(FIXTURES_DIR, 'tier1-proof-pass.json'),
          json: true,
          verbose: false,
        }),
      );

      const parsed = JSON.parse(result.stdout);
      const checkNames = parsed.checks.map((c: { check: string }) => c.check);
      expect(checkNames).not.toContain('canonical_recompute');
      expect(checkNames).not.toContain('server_signature');
    });
  });

  describe('Tampered fixture → exit 1', () => {
    it('exits 1 when verification fails', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_FAIL_RESULT);

      const result = await captureRun(() =>
        runProofCommand({
          filePath: resolve(FIXTURES_DIR, 'tier1-proof-pass.json'),
          json: false,
          verbose: false,
        }),
      );

      expect(result.exitCode).toBe(1);
      expect(result.stdout).toContain('FAIL');
    });

    it('names the failing check in text output', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_FAIL_RESULT);

      const result = await captureRun(() =>
        runProofCommand({
          filePath: resolve(FIXTURES_DIR, 'tier1-proof-pass.json'),
          json: false,
          verbose: false,
        }),
      );

      expect(result.stdout).toContain('merkle_inclusion');
    });
  });

  describe('Missing input file → exit 2', () => {
    it('exits 2 with usage hint when file is not found', async () => {
      const result = await captureRun(() =>
        runProofCommand({
          filePath: '/nonexistent/path/proof.json',
          json: false,
          verbose: false,
        }),
      );

      expect(result.exitCode).toBe(2);
      expect(result.stderr).toContain('Error');
      expect(result.stderr).toContain('could not stat proof file');
      expect(result.stderr).toContain('Usage');
      expect(verifyBundle).not.toHaveBeenCalled();
    });
  });

  describe('Malformed JSON → exit 2', () => {
    it('exits 2 when file is not valid JSON', async () => {
      const { writeFile, unlink } = await import('node:fs/promises');
      const { tmpdir } = await import('node:os');
      const { join } = await import('node:path');
      const tmpFile = join(tmpdir(), 'verify-aul-test-proof-malformed.json');

      await writeFile(tmpFile, '{ not valid json', 'utf-8');

      try {
        const result = await captureRun(() =>
          runProofCommand({ filePath: tmpFile, json: false, verbose: false }),
        );

        expect(result.exitCode).toBe(2);
        expect(result.stderr).toContain('not valid JSON');
      } finally {
        await unlink(tmpFile).catch(() => undefined);
      }
    });
  });

  describe('Unsupported bundle schema version → exit 1', () => {
    it('exits 1 with unsupported version in report', async () => {
      const unsupportedResult: VerificationResult = {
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
      vi.mocked(verifyBundle).mockResolvedValue(unsupportedResult);

      const result = await captureRun(() =>
        runProofCommand({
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
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_PASS_RESULT);

      await captureRun(() =>
        runProofCommand({
          filePath: resolve(FIXTURES_DIR, 'tier1-proof-pass.json'),
          trustAnchorsDer: [new Uint8Array([0x30, 0x82, 0x01, 0x00])],
          json: false,
          verbose: false,
        }),
      );

      expect(vi.mocked(verifyBundle)).toHaveBeenCalledWith(
        expect.any(Object),
        expect.objectContaining({ trustAnchors: expect.any(Array) }),
      );
    });
  });

  describe('--signing-keys / --solana-anchor-wallets', () => {
    it('passes signingKeys and solanaAnchorWallets to verifyBundle', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_PASS_RESULT);

      await captureRun(() =>
        runProofCommand({
          filePath: resolve(FIXTURES_DIR, 'tier1-proof-pass.json'),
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

    // The real verifier, on a reference vector signed by a fixtures key: the
    // keys reaching verifyBundle is the difference between pass and fail.
    it('a fixtures-signed proof passes with the fixtures keys and fails on server_signature without', async () => {
      const actual = await vi.importActual<typeof import('../core.js')>('../core.js');
      vi.mocked(verifyBundle).mockImplementation(actual.verifyBundle);
      const filePath = resolve(SPEC_VECTORS_DIR, 'tier1-pass.json');

      const withKeys = await captureRun(() =>
        runProofCommand({ filePath, signingKeys: FIXTURES_SIGNING_KEYS, json: true, verbose: false }),
      );
      expect(withKeys.exitCode).toBe(0);
      const passed = JSON.parse(withKeys.stdout) as JsonReport;
      expect(passed.verdict).toBe('pass');
      expect(passed.checks.find((c) => c.check === 'server_signature')?.status).toBe('pass');

      const withoutKeys = await captureRun(() =>
        runProofCommand({ filePath, json: true, verbose: false }),
      );
      expect(withoutKeys.exitCode).toBe(1);
      const failed = JSON.parse(withoutKeys.stdout) as JsonReport;
      expect(failed.verdict).toBe('fail');
      expect(failed.checks.filter((c) => c.status === 'fail').map((c) => c.check)).toEqual([
        'server_signature',
      ]);
    });
  });

  describe('--solana-rpc flag', () => {
    it('passes custom solanaRpcUrl to verifyBundle', async () => {
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_PASS_RESULT);
      const customRpc = 'https://api.devnet.solana.com';

      await captureRun(() =>
        runProofCommand({
          filePath: resolve(FIXTURES_DIR, 'tier1-proof-pass.json'),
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

  describe('10 MB input cap', () => {
    let dir: string;

    beforeEach(async () => {
      dir = await mkdtemp(join(tmpdir(), 'verify-aul-cap-'));
    });

    afterEach(async () => {
      await rm(dir, { recursive: true, force: true });
    });

    const run = (filePath: string) =>
      captureRun(() => runProofCommand({ filePath, json: false, verbose: false }));

    it.each([
      ['just under', 10_485_759],
      ['exactly at', 10_485_760],
    ])('accepts a file %s the limit (%i bytes)', async (_name, size) => {
      expect(MAX_INPUT_FILE_BYTES).toBe(10_485_760);
      vi.mocked(verifyBundle).mockResolvedValue(TIER1_PASS_RESULT);

      const result = await run(await writeSizedFile(dir, size, 'json'));

      expect(result.exitCode).toBe(0);
      expect(result.stderr).toBe('');
      expect(verifyBundle).toHaveBeenCalledTimes(1);
    });

    it('refuses a file just over the limit before parsing it', async () => {
      const result = await run(await writeSizedFile(dir, 10_485_761, 'garbage'));

      expect(result.exitCode).toBe(2);
      expect(result.stderr).toContain('proof file exceeds 10 MB cap (10485761 bytes)');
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
        'proof file exceeds 10 MB cap (more than 10485760 bytes read)',
      );
      expect(result.stderr).toContain('Usage');
      expect(verifyBundle).not.toHaveBeenCalled();
    });
  });
});
