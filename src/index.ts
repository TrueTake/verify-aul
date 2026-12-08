/**
 * `@truetake/verify-aul` — public entry point.
 *
 * Isomorphic: runs under Node >=20 and in modern browsers via WebCrypto.
 *
 * See spec/v1.md for the bundle format, verdict truth table, and the
 * verification checks.
 */

export { verifyBundle } from './core.js';

export type {
  Anchor,
  BundleSigningKey,
  Check,
  CheckStatus,
  MerkleProof,
  MerkleSibling,
  SigningKey,
  SolanaAnchor,
  TsaAnchor,
  Verdict,
  VerificationBundle,
  VerificationResult,
  VerifyOptions,
} from './types.js';

export { TRUST_ANCHOR_FINGERPRINTS } from './trust-anchors/fingerprints.js';
export { SIGNING_KEYS } from './trust-anchors/signing-keys.js';
export { SOLANA_ANCHOR_WALLETS } from './trust-anchors/solana-wallets.js';
export { checkSolanaAnchorTransaction, parseSolanaTransaction } from './solana.js';
export type { ParsedSolanaTransaction, SolanaTransactionCheck } from './solana.js';
export type { PinnedSigningKey } from './trust-anchors/signing-keys.js';
