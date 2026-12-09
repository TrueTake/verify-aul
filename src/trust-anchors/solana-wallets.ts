/**
 * TrueTake's Solana anchoring wallets — the accounts that pay for and sign
 * the ledger's memo-anchor transactions, per cluster.
 *
 * A Solana anchor on a bundle signed by a pinned production key (see
 * `signing-keys.ts`) passes only if the transaction's fee payer is one of
 * these. Anyone can write any memo to Solana; this is what makes a passing
 * Solana anchor mean "TrueTake published this root" rather than "someone
 * did".
 *
 * Production anchors on `mainnet-beta` only. A cluster with no entry here has
 * no production wallet: a production-signed bundle carrying a Solana anchor
 * on such a cluster fails that anchor.
 *
 * ## Adding or rotating a wallet
 *
 * The address is the base58 encoding of the raw 32-byte Ed25519 public key of
 * the KMS key the platform anchors with. Compare it against KMS out-of-band;
 * CI can check that an entry is well-formed, not that it is TrueTake's.
 * When the wallet is rotated, ADD the new address and keep the old one:
 * removing an address fails the Solana anchor of every bundle it anchored.
 *
 * Source: AWS KMS `GetPublicKey` on the production anchoring key, read
 * 2026-12-08. First on-chain anchor from this wallet: 2026-04-16.
 */
export const SOLANA_ANCHOR_WALLETS: Readonly<Record<string, readonly string[]>> = {
  'mainnet-beta': ['9HMQ9a8UJ7UQz99rjAkC57R31VenLNkktMTqy5DgP11o'],
};
