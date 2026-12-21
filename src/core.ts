/**
 * AUL Verification Bundle — top-level entry point.
 *
 * Isomorphic — runs identically in Node 18+, browser (WebCrypto), and
 * Next.js client components. No `server-only` guard, no node:crypto.
 *
 * Usage:
 *   import { verifyBundle } from '@truetake/verify-aul';
 *   const result = await verifyBundle(bundle, { solanaRpcUrl: '...' });
 *
 * What a `pass` verdict means: TrueTake issued this event — its hash was
 * signed by a ledger signing key this verifier trusts (pinned in
 * `trust-anchors/signing-keys.ts`, or supplied explicitly by the caller),
 * while that key was valid — and the hash is included in a Merkle root that
 * every anchor in the bundle attests to, at least one of them a Solana
 * anchor sent by one of the ledger's known anchoring wallets. The signature
 * covers only the event hash; that anchor is what binds the Merkle root, the
 * proof and the other anchors to the issuer. Without it the verdict is capped
 * at `partial`. (Sole exception: a caller-supplied key with no
 * `solanaAnchorWallets` named has no wallet set to be held to.)
 *
 * Tier 1 bundles (no `event` field) skip only the canonical-recompute check.
 * The Ed25519 signature check is mandatory for every bundle: it is the one
 * check that ties a bundle to TrueTake, so no verdict other than `fail` is
 * reachable without it (enforced again where the verdict is formed).
 *
 * Trust anchor pinning:
 *   At first call, each bundled PEM cert is parsed, its SubjectKeyIdentifier
 *   extracted, and its SHA-256 compared to TRUST_ANCHOR_FINGERPRINTS. A
 *   mismatch throws immediately — defense against supply-chain substitution.
 *   Each bundled CA counts only for its own anchor label (TSA_LABEL_CA):
 *   a `tsa_freetsa` token must chain to freetsa.pem and a `tsa_digicert`
 *   token to digicert.pem. Caller-supplied CAs are accepted under either
 *   label, and the check details say which CA verified the token.
 *   Pinned signing keys get the same treatment: each key id is re-derived
 *   from its key bytes and a mismatch throws.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

import { canonicalize } from './canonicalize.js';
import { decodeEd25519PublicKey, verifyEd25519Signature } from './ed25519.js';
import { verifyMerkleInclusion } from './merkle.js';
import {
  checkSigningKeyValidity,
  resolveTrustedSigningKeys,
  type TrustedSigningKey,
} from './signing-keys.js';
import { resolveSolanaRpcUrl, verifySolanaMemo } from './solana.js';
import { SOLANA_ANCHOR_WALLETS } from './trust-anchors/solana-wallets.js';
import { extractSkiBytes, parsePemCert, verifyTsaToken, type TsaVerifyResult } from './tsa.js';
import { TRUST_ANCHOR_FINGERPRINTS } from './trust-anchors/fingerprints.js';

import type {
  Anchor,
  Check,
  TsaAnchor,
  VerificationBundle,
  VerificationResult,
  VerifyOptions,
} from './types.js';

// ---------------------------------------------------------------------------
// Bundled PEM constants (see trust-anchors/*.pem for provenance)
// ---------------------------------------------------------------------------

// FreeTSA Root CA — fetched from https://freetsa.org/tsa.crt on 2026-04-15
const FREETSA_PEM = `-----BEGIN CERTIFICATE-----
MIIH/zCCBeegAwIBAgIJAMHphhYNqOmAMA0GCSqGSIb3DQEBDQUAMIGVMREwDwYD
VQQKEwhGcmVlIFRTQTEQMA4GA1UECxMHUm9vdCBDQTEYMBYGA1UEAxMPd3d3LmZy
ZWV0c2Eub3JnMSIwIAYJKoZIhvcNAQkBFhNidXNpbGV6YXNAZ21haWwuY29tMRIw
EAYDVQQHEwlXdWVyemJ1cmcxDzANBgNVBAgTBkJheWVybjELMAkGA1UEBhMCREUw
HhcNMTYwMzEzMDE1MjEzWhcNNDEwMzA3MDE1MjEzWjCBlTERMA8GA1UEChMIRnJl
ZSBUU0ExEDAOBgNVBAsTB1Jvb3QgQ0ExGDAWBgNVBAMTD3d3dy5mcmVldHNhLm9y
ZzEiMCAGCSqGSIb3DQEJARYTYnVzaWxlemFzQGdtYWlsLmNvbTESMBAGA1UEBxMJ
V3VlcnpidXJnMQ8wDQYDVQQIEwZCYXllcm4xCzAJBgNVBAYTAkRFMIICIjANBgkq
hkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtgKODjAy8REQ2WTNqUudAnjhlCrpE6ql
mQfNppeTmVvZrH4zutn+NwTaHAGpjSGv4/WRpZ1wZ3BRZ5mPUBZyLgq0YrIfQ5Fx
0s/MRZPzc1r3lKWrMR9sAQx4mN4z11xFEO529L0dFJjPF9MD8Gpd2feWzGyptlel
b+PqT+++fOa2oY0+NaMM7l/xcNHPOaMz0/2olk0i22hbKeVhvokPCqhFhzsuhKsm
q4Of/o+t6dI7sx5h0nPMm4gGSRhfq+z6BTRgCrqQG2FOLoVFgt6iIm/BnNffUr7V
DYd3zZmIwFOj/H3DKHoGik/xK3E82YA2ZulVOFRW/zj4ApjPa5OFbpIkd0pmzxzd
EcL479hSA9dFiyVmSxPtY5ze1P+BE9bMU1PScpRzw8MHFXxyKqW13Qv7LWw4sbk3
SciB7GACbQiVGzgkvXG6y85HOuvWNvC5GLSiyP9GlPB0V68tbxz4JVTRdw/Xn/XT
FNzRBM3cq8lBOAVt/PAX5+uFcv1S9wFE8YjaBfWCP1jdBil+c4e+0tdywT2oJmYB
BF/kEt1wmGwMmHunNEuQNzh1FtJY54hbUfiWi38mASE7xMtMhfj/C4SvapiDN837
gYaPfs8x3KZxbX7C3YAsFnJinlwAUss1fdKar8Q/YVs7H/nU4c4Ixxxz4f67fcVq
M2ITKentbCMCAwEAAaOCAk4wggJKMAwGA1UdEwQFMAMBAf8wDgYDVR0PAQH/BAQD
AgHGMB0GA1UdDgQWBBT6VQ2MNGZRQ0z357OnbJWveuaklzCBygYDVR0jBIHCMIG/
gBT6VQ2MNGZRQ0z357OnbJWveuakl6GBm6SBmDCBlTERMA8GA1UEChMIRnJlZSBU
U0ExEDAOBgNVBAsTB1Jvb3QgQ0ExGDAWBgNVBAMTD3d3dy5mcmVldHNhLm9yZzEi
MCAGCSqGSIb3DQEJARYTYnVzaWxlemFzQGdtYWlsLmNvbTESMBAGA1UEBxMJV3Vl
cnpidXJnMQ8wDQYDVQQIEwZCYXllcm4xCzAJBgNVBAYTAkRFggkAwemGFg2o6YAw
MwYDVR0fBCwwKjAooCagJIYiaHR0cDovL3d3dy5mcmVldHNhLm9yZy9yb290X2Nh
LmNybDCBzwYDVR0gBIHHMIHEMIHBBgorBgEEAYHyJAEBMIGyMDMGCCsGAQUFBwIB
FidodHRwOi8vd3d3LmZyZWV0c2Eub3JnL2ZyZWV0c2FfY3BzLmh0bWwwMgYIKwYB
BQUHAgEWJmh0dHA6Ly93d3cuZnJlZXRzYS5vcmcvZnJlZXRzYV9jcHMucGRmMEcG
CCsGAQUFBwICMDsaOUZyZWVUU0EgdHJ1c3RlZCB0aW1lc3RhbXBpbmcgU29mdHdh
cmUgYXMgYSBTZXJ2aWNlIChTYWFTKTA3BggrBgEFBQcBAQQrMCkwJwYIKwYBBQUH
MAGGG2h0dHA6Ly93d3cuZnJlZXRzYS5vcmc6MjU2MDANBgkqhkiG9w0BAQ0FAAOC
AgEAaK9+v5OFYu9M6ztYC+L69sw1omdyli89lZAfpWMMh9CRmJhM6KBqM/ipwoLt
nxyxGsbCPhcQjuTvzm+ylN6VwTMmIlVyVSLKYZcdSjt/eCUN+41K7sD7GVmxZBAF
ILnBDmTGJmLkrU0KuuIpj8lI/E6Z6NnmuP2+RAQSHsfBQi6sssnXMo4HOW5gtPO7
gDrUpVXID++1P4XndkoKn7Svw5n0zS9fv1hxBcYIHPPQUze2u30bAQt0n0iIyRLz
aWuhtpAtd7ffwEbASgzB7E+NGF4tpV37e8KiA2xiGSRqT5ndu28fgpOY87gD3ArZ
DctZvvTCfHdAS5kEO3gnGGeZEVLDmfEsv8TGJa3AljVa5E40IQDsUXpQLi8G+UC4
1DWZu8EVT4rnYaCw1VX7ShOR1PNCCvjb8S8tfdudd9zhU3gEB0rxdeTy1tVbNLXW
99y90xcwr1ZIDUwM/xQ/noO8FRhm0LoPC73Ef+J4ZBdrvWwauF3zJe33d4ibxEcb
8/pz5WzFkeixYM2nsHhqHsBKw7JPouKNXRnl5IAE1eFmqDyC7G/VT7OF669xM6hb
Ut5G21JE4cNK6NNucS+fzg1JPX0+3VhsYZjj7D5uljRvQXrJ8iHgr/M6j2oLHvTA
I2MLdq2qjZFDOCXsxBxJpbmLGBx9ow6ZerlUxzws2AWv2pk=
-----END CERTIFICATE-----`;

// DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1 — fetched 2026-12-08
const DIGICERT_PEM = `-----BEGIN CERTIFICATE-----
MIIGtDCCBJygAwIBAgIQDcesVwX/IZkuQEMiDDpJhjANBgkqhkiG9w0BAQsFADBi
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3Qg
RzQwHhcNMjUwNTA3MDAwMDAwWhcNMzgwMTE0MjM1OTU5WjBpMQswCQYDVQQGEwJV
UzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRy
dXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMIIC
IjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtHgx0wqYQXK+PEbAHKx126NG
aHS0URedTa2NDZS1mZaDLFTtQ2oRjzUXMmxCqvkbsDpz4aH+qbxeLho8I6jY3xL1
IusLopuW2qftJYJaDNs1+JH7Z+QdSKWM06qchUP+AbdJgMQB3h2DZ0Mal5kYp77j
YMVQXSZH++0trj6Ao+xh/AS7sQRuQL37QXbDhAktVJMQbzIBHYJBYgzWIjk8eDrY
hXDEpKk7RdoX0M980EpLtlrNyHw0Xm+nt5pnYJU3Gmq6bNMI1I7Gb5IBZK4ivbVC
iZv7PNBYqHEpNVWC2ZQ8BbfnFRQVESYOszFI2Wv82wnJRfN20VRS3hpLgIR4hjzL
0hpoYGk81coWJ+KdPvMvaB0WkE/2qHxJ0ucS638ZxqU14lDnki7CcoKCz6eum5A1
9WZQHkqUJfdkDjHkccpL6uoG8pbF0LJAQQZxst7VvwDDjAmSFTUms+wV/FbWBqi7
fTJnjq3hj0XbQcd8hjj/q8d6ylgxCZSKi17yVp2NL+cnT6Toy+rN+nM8M7LnLqCr
O2JP3oW//1sfuZDKiDEb1AQ8es9Xr/u6bDTnYCTKIsDq1BtmXUqEG1NqzJKS4kOm
xkYp2WyODi7vQTCBZtVFJfVZ3j7OgWmnhFr4yUozZtqgPrHRVHhGNKlYzyjlroPx
ul+bgIspzOwbtmsgY1MCAwEAAaOCAV0wggFZMBIGA1UdEwEB/wQIMAYBAf8CAQAw
HQYDVR0OBBYEFO9vU0rp5AZ8esrikFb2L9RJ7MtOMB8GA1UdIwQYMBaAFOzX44LS
cV1kTN8uZz/nupiuHA9PMA4GA1UdDwEB/wQEAwIBhjATBgNVHSUEDDAKBggrBgEF
BQcDCDB3BggrBgEFBQcBAQRrMGkwJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmRp
Z2ljZXJ0LmNvbTBBBggrBgEFBQcwAoY1aHR0cDovL2NhY2VydHMuZGlnaWNlcnQu
Y29tL0RpZ2lDZXJ0VHJ1c3RlZFJvb3RHNC5jcnQwQwYDVR0fBDwwOjA4oDagNIYy
aHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZFJvb3RHNC5j
cmwwIAYDVR0gBBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEB
CwUAA4ICAQAXzvsWgBz+Bz0RdnEwvb4LyLU0pn/N0IfFiBowf0/Dm1wGc/Do7oVM
Y2mhXZXjDNJQa8j00DNqhCT3t+s8G0iP5kvN2n7Jd2E4/iEIUBO41P5F448rSYJ5
9Ib61eoalhnd6ywFLerycvZTAz40y8S4F3/a+Z1jEMK/DMm/axFSgoR8n6c3nuZB
9BfBwAQYK9FHaoq2e26MHvVY9gCDA/JYsq7pGdogP8HRtrYfctSLANEBfHU16r3J
05qX3kId+ZOczgj5kjatVB+NdADVZKON/gnZruMvNYY2o1f4MXRJDMdTSlOLh0HC
n2cQLwQCqjFbqrXuvTPSegOOzr4EWj7PtspIHBldNE2K9i697cvaiIo2p61Ed2p8
xMJb82Yosn0z4y25xUbI7GIN/TpVfHIqQ6Ku/qjTY6hc3hsXMrS+U0yy+GWqAXam
4ToWd2UQ1KYT70kZjE4YtL8Pbzg0c1ugMZyZZd/BdHLiRu7hAWE6bTEm4XYRkA6T
l4KSFLFk43esaUeqGkH/wyW4N7OigizwJWeukcyIPbAvjSabnf7+Pu0VrFgoiovR
Diyx3zEdmcif/sYQsfch28bZeUz2rtY/9TCA6TD8dC3JE3rYkrhLULy7Dc90G6e8
BlqmyIjlgp2+VqsS9/wQD7yFylIz0scmbKvFoW2jNrbM1pD2T7m3XA==
-----END CERTIFICATE-----`;

// ---------------------------------------------------------------------------
// Bundled PEM content (inline strings — avoids static file-import in vitest/Node)
// ---------------------------------------------------------------------------

/**
 * Load the bundled PEM content for each trust anchor.
 * Returns an array of { filename, pem } entries in the same order as
 * TRUST_ANCHOR_FINGERPRINTS.
 *
 * We use a lazy dynamic import so this works in all contexts:
 *   - Next.js (webpack handles .pem as asset)
 *   - vitest (raw string import via ?raw or inline)
 *   - Node CLI (reads via fs)
 *
 * In practice, the PEM content is small enough to inline here.
 * This avoids bundler-specific .pem handling entirely.
 */
function getBundledPems(): Array<{ filename: string; pem: string }> {
  // Inline the PEM content to avoid any bundler/test-runner complexity.
  // These are updated manually when certs rotate (see trust-anchors/freetsa.pem
  // and trust-anchors/digicert.pem for provenance).
  return [
    {
      filename: 'freetsa.pem',
      pem: FREETSA_PEM,
    },
    {
      filename: 'digicert.pem',
      pem: DIGICERT_PEM,
    },
  ];
}

// ---------------------------------------------------------------------------
// Supported bundle versions
// ---------------------------------------------------------------------------

const SUPPORTED_BUNDLE_VERSIONS = [1];

/** Name of the record added when a verdict is capped for lack of an issuer-bound anchor. */
const ISSUER_ANCHOR_CHECK = 'issuer_anchor';
/** Prefix of every per-anchor check name (`anchor:solana`, `anchor:tsa_…`). */
const ANCHOR_CHECK_PREFIX = 'anchor:';

/**
 * Most entries a bundle's `anchors` may have (spec § 4.5). Every anchor is
 * verified, and a Solana anchor costs up to three network requests, so the
 * count is bounded before any of that work starts. Genuine bundles carry
 * three anchors.
 */
const MAX_ANCHORS = 8;

// ---------------------------------------------------------------------------
// Trust anchor loading and pin check (one-time, lazy)
// ---------------------------------------------------------------------------

interface TrustAnchorEntry {
  filename: string;
  pem: string;
  der: Uint8Array;
}

/** Bundled PEM entries keyed by filename (matches fingerprints.ts keys). */
const BUNDLED_ANCHORS: TrustAnchorEntry[] = getBundledPems().map((e) => ({
  ...e,
  der: null as unknown as Uint8Array,
}));

/**
 * Which bundled CA a TSA anchor label is verified against. A token is
 * accepted under a label only if it chains to that label's CA (or to a CA
 * the caller supplied), never to the CA pinned for another label.
 */
const TSA_LABEL_CA: Record<'tsa_freetsa' | 'tsa_digicert', { file: string; name: string }> = {
  tsa_freetsa: { file: 'freetsa.pem', name: 'FreeTSA' },
  tsa_digicert: { file: 'digicert.pem', name: 'DigiCert' },
};

type TsaLabel = keyof typeof TSA_LABEL_CA;

const isTsaLabel = (type: unknown): type is TsaLabel => type === 'tsa_freetsa' || type === 'tsa_digicert';

/** Pinned CA DERs keyed by bundled filename. */
type PinnedAnchors = ReadonlyMap<string, Uint8Array>;

let _anchorsInitialized = false;
let _anchorDers: PinnedAnchors = new Map();

/**
 * One-time initialization: parse bundled PEMs, extract SKIs, verify pins.
 * Throws if any cert's SKI doesn't match the pinned fingerprint.
 *
 * @param fingerprintsOverride - Optional alternate fingerprint map for tests.
 *   When provided, the production cache is bypassed and the override is used.
 *   Reached only via the `@truetake/verify-aul/testing` subpath export.
 */
function initTrustAnchors(fingerprintsOverride?: Record<string, string>): PinnedAnchors {
  if (!fingerprintsOverride && _anchorsInitialized) return _anchorDers;

  const fingerprints = fingerprintsOverride ?? TRUST_ANCHOR_FINGERPRINTS;
  const ders = new Map<string, Uint8Array>();

  for (const entry of BUNDLED_ANCHORS) {
    const der = parsePemCert(entry.pem);

    // Extract SKI and verify pin
    const skiBytes = extractSkiBytes(der);
    if (!skiBytes) {
      throw new Error(
        `[verify-aul] Trust anchor ${entry.filename} has no SubjectKeyIdentifier extension — ` +
          'cannot verify pin. Bundled certs must include this extension.',
      );
    }

    const skiFingerprint = bytesToHex(sha256(skiBytes));
    const expectedFingerprint = fingerprints[entry.filename];

    if (!expectedFingerprint) {
      throw new Error(
        `[verify-aul] No pinned fingerprint for trust anchor ${entry.filename}. ` +
          'Update src/trust-anchors/fingerprints.ts when adding new anchors.',
      );
    }

    if (skiFingerprint !== expectedFingerprint) {
      throw new Error(
        `[verify-aul] TRUST ANCHOR PIN MISMATCH for ${entry.filename}!\n` +
          `  Expected SKI SHA-256: ${expectedFingerprint}\n` +
          `  Actual   SKI SHA-256: ${skiFingerprint}\n` +
          'The bundled certificate has been replaced. Verification aborted.',
      );
    }

    entry.der = der;
    ders.set(entry.filename, der);
  }

  for (const [label, { file }] of Object.entries(TSA_LABEL_CA)) {
    if (!ders.has(file)) {
      throw new Error(
        `[verify-aul] No bundled trust anchor ${file} for anchor label ${label}. ` +
          'Every TSA label must map to a bundled CA.',
      );
    }
  }

  if (!fingerprintsOverride) {
    _anchorsInitialized = true;
    _anchorDers = ders;
  }
  return ders;
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

/**
 * Internal options — a superset of the public `VerifyOptions` with a
 * fingerprint-map override used only by the test-only subpath export.
 *
 * The `trustAnchorFingerprints` field never appears on the public `VerifyOptions`;
 * adding it there would signal to third-party implementers reading the spec
 * that tests can inject trust anchors, which is not intended.
 */
interface InternalVerifyOptions extends VerifyOptions {
  /** If set, used in place of the production `TRUST_ANCHOR_FINGERPRINTS` for the pin check. */
  trustAnchorFingerprints?: Record<string, string>;
}

/**
 * Verify an AUL verification bundle.
 *
 * Iterates through all checks applicable to the bundle shape and returns a
 * structured result with per-check status and an overall verdict.
 *
 * @param bundle - The bundle to verify (Tier 1 or Tier 2)
 * @param options - Optional overrides for Solana RPC and additional trust anchors
 */
export async function verifyBundle(
  bundle: VerificationBundle,
  options?: VerifyOptions,
): Promise<VerificationResult> {
  return _verifyBundleInternal(bundle, options);
}

/**
 * Test-only entry point, reached via `@truetake/verify-aul/testing`.
 * Accepts a `trustAnchorFingerprints` override so fixtures-CA vectors can be
 * verified without the production pin set.
 */
export async function _verifyBundleWithTestingOverrides(
  bundle: VerificationBundle,
  options?: InternalVerifyOptions,
): Promise<VerificationResult> {
  return _verifyBundleInternal(bundle, options);
}

async function _verifyBundleInternal(
  bundle: VerificationBundle,
  options?: InternalVerifyOptions,
): Promise<VerificationResult> {
  const checks: Check[] = [];
  // When the caller doesn't override, pass through undefined so per-anchor
  // verify picks a cluster-appropriate default (mainnet-beta / devnet /
  // testnet). The URL actually used is reported back from verifyAnchor for
  // Solana anchors and surfaced via rpc_endpoint_used.
  const solanaRpcOverride = options?.solanaRpcUrl;
  let rpcUrlUsed = solanaRpcOverride ?? '';

  // Initialize trust anchors (throws on pin mismatch)
  // Each bundled CA is bound to its own TSA label; caller-supplied CAs are
  // tried under either label once the label's own CA did not verify a token.
  const pinnedAnchors = initTrustAnchors(options?.trustAnchorFingerprints);
  const callerAnchors: Uint8Array[] = options?.trustAnchors ?? [];

  // Trusted ledger signing keys: pinned, plus any the caller supplied.
  // Throws on a pin mismatch or a malformed caller-supplied key.
  const trustedSigningKeys = resolveTrustedSigningKeys(options?.signingKeys);

  // Helper to record a check result
  function pass(check: string, details?: string): void {
    checks.push({ check, status: 'pass', details });
  }
  function fail(check: string, details: string): void {
    checks.push({ check, status: 'fail', details });
  }

  // -------------------------------------------------------------------------
  // Check 1: Bundle schema version
  // -------------------------------------------------------------------------
  if (!SUPPORTED_BUNDLE_VERSIONS.includes(bundle.bundle_schema_version)) {
    fail('bundle_schema_version', `unsupported bundle version: ${bundle.bundle_schema_version}`);
    return buildResult('fail', checks, rpcUrlUsed);
  }
  pass('bundle_schema_version');

  // -------------------------------------------------------------------------
  // Check 2 (Tier 2 only): Canonical recompute
  // event_hash must equal SHA-256(RFC8785-canonicalize(event))
  // -------------------------------------------------------------------------
  if (bundle.event !== undefined) {
    try {
      const canonical = canonicalize(bundle.event);
      if (canonical === undefined) {
        fail('canonical_recompute', 'canonicalization returned undefined');
      } else {
        const recomputedBytes = sha256(new TextEncoder().encode(canonical));
        const recomputed = bytesToHex(recomputedBytes);
        if (recomputed === bundle.event_hash) {
          pass('canonical_recompute');
        } else {
          fail(
            'canonical_recompute',
            `hash mismatch: recomputed ${recomputed}, bundle has ${bundle.event_hash}`,
          );
        }
      }
    } catch (err) {
      fail('canonical_recompute', `error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // -------------------------------------------------------------------------
  // Check 3 (every bundle): Ed25519 server signature against a trusted key
  //
  // Mandatory. A bundle with no signature, or one signed by a key this
  // verifier does not trust, fails — whatever else it contains.
  // -------------------------------------------------------------------------
  const signature = await verifyServerSignature(bundle, trustedSigningKeys);
  checks.push(signature.check);
  const signingKey = signature.key;

  // -------------------------------------------------------------------------
  // Checks 4+: Merkle + anchor verification
  // Skipped on pending bundles (no merkle_proof / no anchors)
  // -------------------------------------------------------------------------
  if (!bundle.merkle_proof || !bundle.anchors) {
    // Pending bundle — anchoring hasn't completed yet. If earlier checks
    // (canonical recompute, signature) failed, the bundle is tampered and
    // verdict must be 'fail'. Otherwise report 'partial' so the UI shows
    // "not fully verified" rather than "checks failed".
    if (bundle.status === 'pending') {
      // No anchors means no trusted time: an active key passes, a retired
      // key fails (see checkSigningKeyValidity).
      if (signingKey) checks.push(checkSigningKeyValidity(signingKey, []));
      checks.push({
        check: 'anchoring',
        status: 'skip',
        details: 'anchoring pending — merkle proof and anchors not yet available',
      });
      return buildResult(
        checks.some((c) => c.status === 'fail') ? 'fail' : 'partial',
        checks,
        rpcUrlUsed,
      );
    }
    // Confirmed/partial bundle must have merkle proof and anchors
    fail('merkle_inclusion', 'confirmed bundle is missing merkle_proof or anchors');
    return buildResult('fail', checks, rpcUrlUsed);
  }

  // -------------------------------------------------------------------------
  // Check 4: Merkle inclusion
  // -------------------------------------------------------------------------
  try {
    const included = verifyMerkleInclusion(bundle.event_hash, {
      siblings: bundle.merkle_proof.siblings,
      root: bundle.merkle_proof.root,
    });
    if (included) {
      pass('merkle_inclusion');
    } else {
      fail(
        'merkle_inclusion',
        `event hash ${bundle.event_hash.slice(0, 16)}... not included in Merkle root ${bundle.merkle_proof.root.slice(0, 16)}...`,
      );
    }
  } catch (err) {
    fail('merkle_inclusion', `error: ${err instanceof Error ? err.message : String(err)}`);
  }

  // -------------------------------------------------------------------------
  // Check 5+: Per-anchor verification
  // -------------------------------------------------------------------------
  // genTime of every TSA token that verified against a pinned CA — the only
  // trusted clock available for the signing-key validity check.
  const verifiedTsaGenTimes: Date[] = [];

  // Who may have sent a Solana anchor depends on whose ledger this is. A
  // bundle signed by a caller-supplied key belongs to a ledger the caller
  // vouched for, anchoring from wallets only the caller can name; if the
  // caller named none, the sender goes unchecked. Anything else is held to
  // the production wallets pinned in the package.
  const callerWallets =
    signingKey?.source === 'caller-supplied' ? options?.solanaAnchorWallets || undefined : undefined;
  const senderUnchecked = signingKey?.source === 'caller-supplied' && callerWallets === undefined;
  const solanaSenders = (cluster: string): ReadonlySet<string> | undefined =>
    signingKey?.source === 'caller-supplied'
      ? callerWallets && new Set(callerWallets)
      : new Set(Object.hasOwn(SOLANA_ANCHOR_WALLETS, cluster) ? SOLANA_ANCHOR_WALLETS[cluster] : []);

  // True once some Solana anchor passed with its sender checked against the
  // ledger's known wallets. The server signature covers only the event hash,
  // so this is the one thing that ties the bundle's Merkle root — and with
  // it the proof and every other anchor — to the issuer.
  let issuerAnchored = false;

  if (!Array.isArray(bundle.anchors) || bundle.anchors.length === 0) {
    fail('anchors', 'no anchors present in confirmed bundle');
  } else if (bundle.anchors.length > MAX_ANCHORS) {
    // Rejected whole, before any anchor is looked at or any request is made.
    fail(
      'anchors',
      `too many anchors: the bundle has ${bundle.anchors.length}, and at most ${MAX_ANCHORS} are allowed`,
    );
  } else {
    const merkleRoot = bundle.merkle_proof.root;
    const results = await Promise.all(
      bundle.anchors.map((anchor) =>
        verifyAnchor(anchor, merkleRoot, pinnedAnchors, callerAnchors, solanaRpcOverride, solanaSenders),
      ),
    );
    for (const { check, rpcUrlUsed: url, tsaGenTime, senderChecked } of mergeIdenticalTsaAnchors(
      bundle.anchors,
      results,
    )) {
      checks.push(check);
      if (url !== undefined) rpcUrlUsed = url;
      if (check.status === 'pass' && tsaGenTime !== undefined) verifiedTsaGenTimes.push(tsaGenTime);
      if (check.status === 'pass' && senderChecked === true) issuerAnchored = true;
    }
  }

  // -------------------------------------------------------------------------
  // Signing-key validity: was the bundle anchored while its key was valid?
  // -------------------------------------------------------------------------
  if (signingKey) checks.push(checkSigningKeyValidity(signingKey, verifiedTsaGenTimes));

  // -------------------------------------------------------------------------
  // Compute final verdict
  // -------------------------------------------------------------------------
  // What the bundle says about its own anchors, none of it signed.
  const producerClaims = describeProducerClaims(bundle);

  const hasFailure = checks.some((c) => c.status === 'fail');
  if (hasFailure) {
    return { ...buildResult('fail', checks, rpcUrlUsed), producer_claims: producerClaims };
  }

  // `pass` needs a Solana anchor from one of the ledger's known wallets. The
  // one case with no such requirement is the one where there is no wallet
  // set to hold the anchor to: a caller-supplied key with no wallets named.
  // `buildResult` applies the cap.
  const issuerAnchorMissing = !senderUnchecked && !issuerAnchored;

  // partial = all checks passed, but bundle reported some providers terminal-failed.
  // `partial_anchors_reason` is an unsigned producer claim (`producer_claims`).
  if (Array.isArray(bundle.partial_anchors_reason) && bundle.partial_anchors_reason.length > 0) {
    return {
      ...buildResult('partial', checks, rpcUrlUsed, issuerAnchorMissing),
      producer_claims: producerClaims,
    };
  }

  return {
    ...buildResult('pass', checks, rpcUrlUsed, issuerAnchorMissing),
    producer_claims: producerClaims,
  };
}

// ---------------------------------------------------------------------------
// Producer claims (unsigned)
// ---------------------------------------------------------------------------

/** Most characters of one bundle-supplied value shown in a report. */
const CLAIM_VALUE_MAX_CHARS = 40;
/** Most bundle-supplied values shown per list in a report. */
const CLAIM_LIST_MAX = 8;

/** Replace anything outside printable ASCII and cap the length. */
function sanitizeClaim(value: unknown): string {
  return String(value)
    .replace(/[^\x20-\x7e]/g, '?')
    .slice(0, CLAIM_VALUE_MAX_CHARS);
}

function capClaims(values: string[]): { shown: string[]; omitted: number } {
  return {
    shown: values.slice(0, CLAIM_LIST_MAX),
    omitted: Math.max(0, values.length - CLAIM_LIST_MAX),
  };
}

/**
 * The anchor providers the bundle names and the failed providers it reports
 * in `partial_anchors_reason`. Neither is covered by the ledger signature,
 * so both are claims made by the bundle's producer, not verified facts.
 * Values are sanitised and capped because they are printed in every report.
 */
function describeProducerClaims(
  bundle: VerificationBundle,
): NonNullable<VerificationResult['producer_claims']> {
  const anchors: unknown[] = Array.isArray(bundle.anchors) ? bundle.anchors : [];
  const providers = capClaims([
    ...new Set(anchors.map((a) => sanitizeClaim((a as { type?: unknown } | null)?.type))),
  ]);
  const rawReasons: unknown[] = Array.isArray(bundle.partial_anchors_reason)
    ? bundle.partial_anchors_reason
    : [];
  const reasons = capClaims(rawReasons.map(sanitizeClaim));
  const more = (omitted: number) => (omitted > 0 ? ` (and ${omitted} more)` : '');

  const providerText =
    providers.shown.length > 0 ? providers.shown.join(', ') + more(providers.omitted) : 'none';
  const reasonText =
    reasons.shown.length > 0
      ? `failed providers: ${reasons.shown.join(', ')}${more(reasons.omitted)}`
      : 'no failed providers';

  return {
    providers: providers.shown,
    partial_anchors_reason: reasons.shown,
    note:
      "Unsigned claims made by the bundle's producer, not covered by the ledger signature: " +
      `the bundle names the anchor providers ${providerText} and reports ${reasonText} in partial_anchors_reason. ` +
      'Only the anchor checks listed are verified; the verdict does not show that any particular provider anchored this bundle.',
  };
}

// ---------------------------------------------------------------------------
// Identical TSA tokens count as one check
// ---------------------------------------------------------------------------

type AnchorResult = Awaited<ReturnType<typeof verifyAnchor>>;

/**
 * Collapse TSA anchors that carry the same token into one check record.
 *
 * Tokens are identified by the SHA-256 of the TSTInfo octets the TSA signed
 * (`tstInfoSha256`), never by the bundle's bytes: the token parser accepts
 * other base64 and BER encodings and ignores bytes after the DER, so one
 * token can be written many ways. Within a label, copies merge into one
 * record at the first copy's position, which passes only if every copy
 * passed. Across labels, one token cannot come from two authorities: a
 * later label's passing record for a token that already passed fails.
 * Results without a digest (unreadable tokens), Solana and unknown anchors
 * stay one-for-one.
 */
function mergeIdenticalTsaAnchors(anchors: unknown[], results: AnchorResult[]): AnchorResult[] {
  const groups = new Map<string, AnchorResult[]>();
  const order: (AnchorResult | { groupKey: string })[] = [];
  results.forEach((result, i) => {
    const type = (anchors[i] as { type?: unknown } | null)?.type;
    if (!isTsaLabel(type) || result.tstInfoSha256 === undefined) {
      order.push(result);
      return;
    }
    const key = `${type}\0${result.tstInfoSha256}`;
    const group = groups.get(key);
    if (group) {
      group.push(result);
    } else {
      groups.set(key, [result]);
      order.push({ groupKey: key });
    }
  });

  const merged: AnchorResult[] = order.map((entry) => {
    if (!('groupKey' in entry)) return entry;
    const group = groups.get(entry.groupKey)!;
    const failing = group.find((r) => r.check.status !== 'pass');
    const base = failing ?? group[0]!;
    if (group.length === 1) return base;
    const label = base.check.check.slice(ANCHOR_CHECK_PREFIX.length);
    const note = `${group.length} identical ${label} anchors counted as one check`;
    return {
      ...base,
      check: { ...base.check, details: base.check.details ? `${base.check.details}; ${note}` : note },
      tsaGenTime: failing ? undefined : base.tsaGenTime,
    };
  });

  // One token, two labels: only reachable through a caller-supplied CA.
  const passedUnder = new Map<string, string>();
  return merged.map((result) => {
    const digest = result.tstInfoSha256;
    const label = result.check.check.slice(ANCHOR_CHECK_PREFIX.length);
    if (digest === undefined || result.check.status !== 'pass' || !isTsaLabel(label)) return result;
    const first = passedUnder.get(digest);
    if (first === undefined) {
      passedUnder.set(digest, label);
      return result;
    }
    if (first === label) return result;
    return {
      ...result,
      check: {
        check: result.check.check,
        status: 'fail',
        details: `the same token already verified as ${ANCHOR_CHECK_PREFIX}${first}; one token cannot come from two timestamping authorities`,
      },
      tsaGenTime: undefined,
    };
  });
}

// ---------------------------------------------------------------------------
// Per-anchor verification dispatcher
// ---------------------------------------------------------------------------

async function verifyAnchor(
  anchor: Anchor,
  merkleRoot: string,
  pinnedAnchors: PinnedAnchors,
  callerAnchors: Uint8Array[],
  solanaRpcOverride: string | undefined,
  solanaSenders: (cluster: string) => ReadonlySet<string> | undefined,
): Promise<{
  check: Check;
  rpcUrlUsed?: string;
  tsaGenTime?: Date;
  /** Solana only: the fee payer was checked against a known wallet set. */
  senderChecked?: boolean;
  /** TSA only: SHA-256 of the signed TSTInfo, used to merge identical tokens. */
  tstInfoSha256?: string;
}> {
  const checkName = `${ANCHOR_CHECK_PREFIX}${String((anchor as { type?: unknown } | null)?.type)}`;
  if (anchor === null || typeof anchor !== 'object') {
    return { check: { check: checkName, status: 'fail', details: 'anchor is not an object' } };
  }

  if (anchor.type === 'solana') {
    const plannedRpcUrl = resolveSolanaRpcUrl(anchor.cluster, solanaRpcOverride);
    try {
      const result = await verifySolanaMemo(
        anchor.signature,
        anchor.cluster,
        merkleRoot,
        solanaRpcOverride,
        solanaSenders(String(anchor.cluster)),
      );
      let check: Check;
      if (result.verified) {
        check = {
          check: checkName,
          status: 'pass',
          details:
            [
              result.slot !== undefined ? `slot=${result.slot}` : null,
              result.feePayer !== undefined
                ? `payer=${result.feePayer} (${result.senderChecked ? 'trusted anchoring wallet' : 'sender not checked'})`
                : null,
            ]
              .filter((part) => part !== null)
              .join(' ') || undefined,
        };
      } else if (result.unanswered === true) {
        // The endpoint said nothing about the transaction, so the anchor is
        // unchecked, not refuted. `buildResult` caps the verdict at `partial`
        // for any unchecked anchor.
        check = {
          check: checkName,
          status: 'skip',
          // The reason comes first and the advice last: the CLI cuts details
          // short by default, and the reason is the part that differs.
          details: `not checked: ${result.reason ?? 'unknown reason'} — re-run or use another RPC endpoint`,
        };
      } else {
        check = {
          check: checkName,
          status: 'fail',
          details: `solana anchor not verified: ${result.reason ?? 'unknown reason'}`,
        };
      }
      return {
        check,
        rpcUrlUsed: result.rpcUrlUsed,
        senderChecked: result.verified && result.senderChecked === true,
      };
    } catch (err) {
      return {
        check: {
          check: checkName,
          status: 'fail',
          details: `error: ${err instanceof Error ? err.message : String(err)}`,
        },
        rpcUrlUsed: plannedRpcUrl,
      };
    }
  }

  if (isTsaLabel(anchor.type)) {
    const tsaAnchor = anchor as TsaAnchor;
    const { file, name } = TSA_LABEL_CA[anchor.type];
    try {
      // A throw from either attempt counts as that attempt's error, so a
      // throw against the pinned CA still lets the caller's CAs be tried.
      const attempt = async (anchorsToTry: Uint8Array[]): Promise<TsaVerifyResult> => {
        try {
          return await verifyTsaToken(tsaAnchor.token, merkleRoot, anchorsToTry);
        } catch (err) {
          return { verified: false, error: err instanceof Error ? err.message : String(err) };
        }
      };
      const genTimeText = (r: TsaVerifyResult) =>
        r.genTime ? `genTime=${r.genTime.toISOString()} ` : '';

      const own = await attempt([pinnedAnchors.get(file)!]);
      if (own.verified) {
        return {
          check: { check: checkName, status: 'pass', details: `${genTimeText(own)}ca=${file} (pinned)` },
          // The CA-signed time from the token itself — never the bundle's
          // `external_timestamp`, which is whatever the bundle author wrote.
          tsaGenTime: own.genTime,
          tstInfoSha256: own.tstInfoSha256,
        };
      }

      const caller = callerAnchors.length > 0 ? await attempt(callerAnchors) : undefined;
      if (caller?.verified) {
        return {
          check: { check: checkName, status: 'pass', details: `${genTimeText(caller)}ca=caller-supplied` },
          tsaGenTime: caller.genTime,
          tstInfoSha256: caller.tstInfoSha256 ?? own.tstInfoSha256,
        };
      }

      return {
        check: {
          check: checkName,
          status: 'fail',
          details:
            `not verified against the CA pinned for ${anchor.type} (${name}, ${file}): ` +
            `${own.error ?? 'TSA token verification failed'}` +
            (caller ? `; caller-supplied CAs: ${caller.error ?? 'TSA token verification failed'}` : ''),
        },
        tstInfoSha256: own.tstInfoSha256 ?? caller?.tstInfoSha256,
      };
    } catch (err) {
      return {
        check: {
          check: checkName,
          status: 'fail',
          details: `error: ${err instanceof Error ? err.message : String(err)}`,
        },
      };
    }
  }

  return {
    check: {
      check: checkName,
      status: 'fail',
      details: `unknown anchor type: ${(anchor as Anchor).type}`,
    },
  };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX128_RE = /^[0-9a-f]{128}$/;

/**
 * Check 3. Verify `server_signature` over the raw `event_hash` bytes against
 * a trusted signing key selected by `signing_key_id`.
 *
 * The key bytes come from the verifier's trusted set only. `bundle.signing_keys`
 * is untrusted: if it carries an entry for the same key id, that entry must be
 * byte-identical to the trusted key (a bundle that names a trusted key id but
 * ships different key bytes is malformed or hostile), and it is otherwise
 * ignored.
 *
 * Returns the trusted key on success so the caller can run the validity-window
 * check; `key` is undefined on any failure.
 */
async function verifyServerSignature(
  bundle: VerificationBundle,
  trustedKeys: Map<string, TrustedSigningKey>,
): Promise<{ check: Check; key?: TrustedSigningKey }> {
  const failed = (details: string): { check: Check } => ({
    check: { check: 'server_signature', status: 'fail', details },
  });

  if (bundle.server_signature === undefined || bundle.signing_key_id === undefined) {
    return failed(
      'bundle is not signed: server_signature and signing_key_id are required on every bundle',
    );
  }
  if (typeof bundle.server_signature !== 'string' || !HEX128_RE.test(bundle.server_signature)) {
    return failed('server_signature is not a 128-char lowercase hex string');
  }
  if (typeof bundle.signing_key_id !== 'string') {
    return failed('signing_key_id is not a string');
  }
  if (typeof bundle.event_hash !== 'string' || !HEX64_RE.test(bundle.event_hash)) {
    return failed('event_hash is not a 64-char lowercase hex string');
  }

  const key = trustedKeys.get(bundle.signing_key_id);
  if (!key) {
    return failed(
      `signing key ${bundle.signing_key_id} is not a trusted TrueTake ledger signing key ` +
        '(keys embedded in the bundle are not trusted; if TrueTake has rotated its key, ' +
        'a newer @truetake/verify-aul release is required)',
    );
  }

  if (bundle.signing_keys !== undefined) {
    if (!Array.isArray(bundle.signing_keys)) {
      return failed('signing_keys is not an array');
    }
    for (const entry of bundle.signing_keys) {
      if (entry?.fingerprint !== key.keyId) continue;
      let embedded: Uint8Array;
      try {
        embedded = decodeEd25519PublicKey(entry.public_key_base64url);
      } catch {
        return failed(`bundle.signing_keys entry for ${key.keyId} is not a valid Ed25519 key`);
      }
      if (!bytesEqual(embedded, key.publicKey)) {
        return failed(
          `bundle.signing_keys entry for ${key.keyId} does not match the trusted key with that id`,
        );
      }
    }
  }

  try {
    // The server signs the raw event hash bytes:
    //   kmsSigner.sign(Buffer.from(eventHash, 'hex'))
    const valid = await verifyEd25519Signature(
      bundle.server_signature,
      hexToBytes(bundle.event_hash),
      key.publicKey,
    );
    if (!valid) return failed('Ed25519 signature verification failed');
  } catch (err) {
    return failed(`error: ${err instanceof Error ? err.message : String(err)}`);
  }

  return {
    check: { check: 'server_signature', status: 'pass', details: `key=${key.keyId} (${key.source})` },
    key,
  };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/**
 * Form the result. Enforces the pass invariant at the one place a verdict is
 * produced: no verdict other than `fail` without a passing `server_signature`
 * record and no failing check. Every return path goes through here, so a
 * future refactor of the check sequence cannot silently drop the signature
 * requirement.
 *
 * It also applies the issuer-anchor cap: when `issuerAnchorMissing` is set —
 * the bundle is held to a known anchoring-wallet set and no Solana anchor
 * from one of those wallets passed — a verdict that would be `pass` becomes
 * `partial`, and an `issuer_anchor` record (status `skip`, so it is not a
 * failure) says why.
 *
 * And the unchecked-anchor cap: an `anchor:*` record with status `skip` (the
 * verifier could not reach the anchor's endpoint) holds the verdict at
 * `partial` on every path, the one with no wallet set included.
 *
 * Exported so tests can exercise the invariant directly: the check sequence
 * always records a `server_signature` result before any verdict is formed,
 * so no bundle can reach the guard on its own. Not part of the package's
 * public API (`index.ts` does not re-export it).
 */
export function buildResult(
  verdict: VerificationResult['verdict'],
  checks: Check[],
  rpcUrl: string,
  issuerAnchorMissing = false,
): VerificationResult {
  if (verdict !== 'fail') {
    const signed = checks.some((c) => c.check === 'server_signature' && c.status === 'pass');
    const anyFailure = checks.some((c) => c.status === 'fail');
    if (!signed || anyFailure) {
      if (!signed && !checks.some((c) => c.check === 'server_signature')) {
        checks.push({
          check: 'server_signature',
          status: 'fail',
          details: 'no verified server signature',
        });
      }
      verdict = 'fail';
    }
  }
  // An anchor the verifier could not check (its endpoint gave no answer) is
  // neither a pass nor a failure. It can never count towards `pass`: without
  // this cap, a bundle with no wallet set to be held to would reach `pass`
  // on an RPC outage, with its Solana anchor never looked at.
  const anchorUnchecked = checks.some(
    (c) => c.check.startsWith(ANCHOR_CHECK_PREFIX) && c.status === 'skip',
  );
  if (verdict !== 'fail' && issuerAnchorMissing) {
    checks.push({
      check: ISSUER_ANCHOR_CHECK,
      status: 'skip',
      // Said in every case, an unchecked anchor included: a re-anchored bundle
      // verified against a dead endpoint must read no more kindly than one
      // with no Solana anchor at all.
      details:
        "no Solana anchor from the ledger's anchoring wallet: the anchoring in this bundle " +
        "is not tied to the ledger's anchoring wallet, so it does not show the ledger " +
        'published this Merkle root' +
        (anchorUnchecked ? ' (the Solana anchor could not be checked)' : ''),
    });
    verdict = 'partial';
  }
  if (verdict !== 'fail' && anchorUnchecked) verdict = 'partial';
  return { verdict, checks, rpc_endpoint_used: rpcUrl };
}
