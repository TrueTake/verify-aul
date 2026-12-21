/**
 * Types for the AUL verification bundle and result.
 *
 * These types are the contract between the server (which emits bundles) and
 * the verifier (which consumes them). They are isomorphic — safe to import
 * in Node scripts, server code, and browser client components.
 */

// ---------------------------------------------------------------------------
// Bundle input types
// ---------------------------------------------------------------------------

/** Sibling node in a Merkle inclusion proof. */
export interface MerkleSibling {
  hash: string; // 64-char lowercase hex
  direction: 'left' | 'right';
}

/**
 * Field-disclosure payload shape (spec §10.2).
 *
 * The normative shape is defined in `spec/schema/disclosure.v1.json` and §10.2
 * of `spec/v1.md`. This TypeScript interface is illustrative — it matches the
 * schema's required fields but does not substitute for schema validation at
 * I/O boundaries.
 */
export interface Disclosure {
  field_path: string;
  /** 16-byte salt, unpadded base64url (22 chars). */
  salt: string;
  merkle_path: MerkleSibling[];
  /** 64-char lowercase hex. MUST equal `bundle.event.metadata.event_root` (§10.7). */
  root: string;
  /** 64-char lowercase hex. MUST equal `bundle.event_hash` (§10.7). */
  event_hash: string;
}

/** RFC 6962 Merkle inclusion proof. */
export interface MerkleProof {
  leaf_index: number;
  siblings: MerkleSibling[];
  root: string; // 64-char lowercase hex
}

/**
 * Signing key embedded in a bundle.
 *
 * Untrusted input: the verifier never uses these bytes as key material. The
 * signature is verified against the verifier's own pinned key set (or keys the
 * caller supplied via `VerifyOptions.signingKeys`); an entry here is only
 * cross-checked for consistency with the trusted key of the same id.
 */
export interface BundleSigningKey {
  fingerprint: string; // 16-char base64url fingerprint
  public_key_base64url: string; // raw 32-byte Ed25519 public key, base64url encoded
  status: 'active' | 'retired';
}

/** Solana anchor record. */
export interface SolanaAnchor {
  type: 'solana';
  signature: string; // base58-encoded transaction signature
  cluster: string; // e.g. 'mainnet-beta'
}

/** TSA anchor record (FreeTSA or DigiCert). */
export interface TsaAnchor {
  type: 'tsa_freetsa' | 'tsa_digicert';
  token: string; // base64-encoded DER TimeStampToken
  external_timestamp: string; // ISO 8601
}

export type Anchor = SolanaAnchor | TsaAnchor;

/**
 * Verification bundle shape.
 *
 * Tier 1 (no auth): omits `event`. Tier 2 includes it.
 *
 * Every bundle, Tier 1 included, must carry `server_signature` and
 * `signing_key_id`: the signature is over `event_hash`, so it discloses
 * nothing about the event, and it is the only thing that ties a bundle to
 * TrueTake. A bundle without one verifies `fail`.
 *
 * Pending bundles (status === 'pending') omit `merkle_proof` and `anchors`.
 */
export interface VerificationBundle {
  bundle_schema_version: number;
  status: 'confirmed' | 'pending' | 'partial';

  event_hash: string; // 64-char lowercase hex

  // Tier 2 only (present when authorized deal-party or admin fetches):
  event?: Record<string, unknown>; // HashInputV2 JSON object

  // Required for any verdict other than `fail` (optional in the type because
  // the verifier has to handle bundles that omit them):
  server_signature?: string; // 128-char hex Ed25519 signature over event_hash bytes
  signing_key_id?: string; // 16-char base64url id of the signing key

  // Informational and untrusted (see BundleSigningKey):
  signing_keys?: BundleSigningKey[];

  // Present on confirmed/partial bundles:
  merkle_proof?: MerkleProof;
  anchors?: Anchor[];

  /**
   * Lists anchor provider names that terminal-failed after retries.
   * Present (possibly empty []) on confirmed/partial bundles.
   * Empty → fully confirmed. Non-empty → partial.
   * An unsigned claim made by the bundle's producer: the ledger signature
   * does not cover it, so it is reported back in `producer_claims`.
   */
  partial_anchors_reason?: string[];
}

// ---------------------------------------------------------------------------
// Verification result types
// ---------------------------------------------------------------------------

export type CheckStatus = 'pass' | 'fail' | 'skip';

export interface Check {
  check: string;
  status: CheckStatus;
  details?: string;
}

export type Verdict = 'pass' | 'fail' | 'partial';

export interface VerificationResult {
  verdict: Verdict;
  checks: Check[];
  /** Solana RPC URL actually used during verification (always set, even if Solana not in bundle). */
  rpc_endpoint_used: string;
  /**
   * What the bundle says about its own anchors: the anchor providers it
   * names and the failed providers in its `partial_anchors_reason`. These
   * values come from the bundle, are not covered by the ledger signature and
   * are not verified; `note` says so in one sentence every report prints.
   * Values are sanitised (printable ASCII, at most 40 characters, at most 8
   * per list). Set on every result that reached the anchor checks.
   */
  producer_claims?: {
    providers: string[];
    partial_anchors_reason: string[];
    note: string;
  };
}

// ---------------------------------------------------------------------------
// Verifier options
// ---------------------------------------------------------------------------

/**
 * A ledger signing key supplied by the caller (see `VerifyOptions.signingKeys`).
 * The key id a bundle selects it by is derived from the key bytes:
 * `base64url(SHA-256(raw public key))[:16]`.
 */
export interface SigningKey {
  /** Raw 32-byte Ed25519 public key, unpadded base64url (43 chars). */
  publicKeyBase64Url: string;
  /**
   * Optional lower bound on the anchor time of bundles this key signed: an
   * RFC 3339 instant with `Z` or a numeric offset (`2026-01-01T00:00:00Z`).
   * `null`/absent = no lower bound.
   */
  notBefore?: string | null;
  /**
   * Optional upper bound (set for a retired key), in the same format;
   * `null`/absent = still active.
   */
  notAfter?: string | null;
}

export interface VerifyOptions {
  /**
   * Additional trust anchors (DER-encoded X.509 certificates as Uint8Arrays).
   * These are additive — they extend the bundled anchors, and they skip the
   * SubjectKeyIdentifier pin check (user supplies them explicitly). A TSA
   * token's signer certificate must chain to a bundled or supplied anchor.
   */
  trustAnchors?: Uint8Array[];

  /**
   * Additional ledger signing keys to accept, on top of the TrueTake
   * production keys pinned in the package. Additive, and entirely the
   * caller's responsibility: a bundle signed by one of these keys can reach
   * `pass`, so only supply keys obtained from a source you trust (for example
   * a non-production TrueTake environment's
   * `/.well-known/ledger-public-key.json`). Never populate this from the
   * bundle being verified. A pinned key always takes precedence over a
   * supplied key with the same id.
   */
  signingKeys?: SigningKey[];

  /**
   * Solana wallets (base58 addresses) that anchor for the ledgers whose keys
   * are given in `signingKeys`. Only consulted when the bundle's signature
   * was verified by a caller-supplied key: its Solana anchor transaction
   * must then have been signed, as fee payer, by one of these wallets, on
   * any cluster — and the bundle needs at least one such anchor to reach
   * `pass`; without one the verdict is capped at `partial` (an `issuer_anchor`
   * check says why). Omit to leave the sender of such a bundle's Solana
   * anchor unchecked, in which case no Solana anchor is required for `pass`.
   *
   * Has no effect on a bundle signed by a pinned production key: those must
   * be anchored by a wallet pinned in the package, and likewise need at least
   * one such anchor to reach `pass`.
   */
  solanaAnchorWallets?: string[];

  /**
   * Override the Solana RPC endpoint.
   * Defaults to https://api.mainnet-beta.solana.com
   */
  solanaRpcUrl?: string;
}
