/**
 * Shared entry point for the `bundle` and `proof` subcommands.
 *
 * Tier 1 proofs and Tier 2 bundles flow through the same verifier core (both
 * must carry a server signature by a trusted key); the
 * label ("bundle" / "proof") is only used to style the report output and the
 * usage hint in error messages.
 *
 * The input file is capped at 10 MB and refused before it is parsed (spec §10.10).
 */

import { resolve } from 'node:path';

import { verifyBundle } from '../core.js';
import type { SigningKey, VerificationBundle, VerifyOptions } from '../types.js';

import { readCappedTextFile } from './read-capped-file.js';
import { formatJson, formatText } from './report.js';

export interface VerifyCommandOptions {
  filePath: string;
  trustAnchorsDer?: Uint8Array[];
  /** Extra ledger signing keys to trust (from `--signing-keys`). */
  signingKeys?: SigningKey[];
  /** Anchoring wallets of the supplied keys' ledger (from `--solana-anchor-wallets`). */
  solanaAnchorWallets?: string[];
  solanaRpcUrl?: string;
  json: boolean;
  verbose: boolean;
}

export async function runVerifyCommand(
  label: 'bundle' | 'proof',
  opts: VerifyCommandOptions,
): Promise<void> {
  const absPath = resolve(opts.filePath);

  const read = await readCappedTextFile(label, opts.filePath);
  if ('error' in read) {
    process.stderr.write(
      `Error: ${read.error}\nUsage: verify-aul ${label} <file.json> [--signing-keys <path>] [--solana-anchor-wallets <addr[,addr...]>] [--trust-anchors <path>] [--solana-rpc <url>] [--json] [--verbose]\n`,
    );
    process.exit(read.exitCode);
  }
  const raw = read.body;

  let bundle: VerificationBundle;
  try {
    bundle = JSON.parse(raw) as VerificationBundle;
  } catch {
    process.stderr.write(
      `Error: file is not valid JSON: ${absPath}\nUsage: verify-aul ${label} <file.json>\n`,
    );
    process.exit(2);
  }

  const verifyOptions: VerifyOptions = {};
  if (opts.trustAnchorsDer && opts.trustAnchorsDer.length > 0) {
    verifyOptions.trustAnchors = opts.trustAnchorsDer;
  }
  if (opts.signingKeys && opts.signingKeys.length > 0) {
    verifyOptions.signingKeys = opts.signingKeys;
  }
  if (opts.solanaAnchorWallets && opts.solanaAnchorWallets.length > 0) {
    verifyOptions.solanaAnchorWallets = opts.solanaAnchorWallets;
  }
  if (opts.solanaRpcUrl) {
    verifyOptions.solanaRpcUrl = opts.solanaRpcUrl;
  }

  let result;
  try {
    result = await verifyBundle(bundle, verifyOptions);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error: verification failed unexpectedly: ${msg}\n`);
    process.exit(1);
  }

  const useTty = !opts.json && !!process.stdout.isTTY;
  if (opts.json) {
    process.stdout.write(formatJson(label, opts.filePath, result) + '\n');
  } else {
    process.stdout.write(
      formatText(label, opts.filePath, result, { useTty, verbose: opts.verbose }) + '\n',
    );
  }

  process.exit(result.verdict === 'pass' ? 0 : 1);
}
