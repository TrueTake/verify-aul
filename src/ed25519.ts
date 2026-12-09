/**
 * Ed25519 signature verification.
 *
 * Uses @noble/ed25519 — pure JS, isomorphic, works in Node and all evergreen
 * browsers. Consumes raw 32-byte public keys, the format published by
 * /.well-known/ledger-public-key.json and pinned in
 * `trust-anchors/signing-keys.ts`.
 *
 * Why not SubtleCrypto?  WebCrypto Ed25519 is not baseline available
 * (Chrome unflagged 2024, Firefox ESR behind flag, Safari partial), and SPKI
 * vs. raw key import semantics differ from Node's crypto, creating
 * silent-divergence risk. @noble/ed25519 avoids all of that.
 *
 * The async API (`verifyAsync`) is used because it delegates to WebCrypto
 * (globalThis.crypto.subtle) in both Node 18+ and browsers, which avoids the
 * need to manually set the sha512Sync shim required by the sync API.
 */

import { verifyAsync } from '@noble/ed25519';
import { hexToBytes } from '@noble/hashes/utils.js';

/**
 * Verify an Ed25519 signature.
 *
 * @param signatureHex - 128-char hex string (64-byte raw signature)
 * @param messageBytes - The bytes that were signed (typically event hash bytes)
 * @param publicKey - Raw 32-byte Ed25519 public key. Callers pass key bytes
 *   they already trust (a pinned or caller-supplied key) — never bytes taken
 *   from the bundle under verification.
 * @returns Promise<true> if valid; throws or returns false on any failure
 */
export async function verifyEd25519Signature(
  signatureHex: string,
  messageBytes: Uint8Array,
  publicKey: Uint8Array,
): Promise<boolean> {
  const signatureBytes = hexToBytes(signatureHex);
  return verifyAsync(signatureBytes, messageBytes, publicKey);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const RAW_ED25519_KEY_B64URL = /^[A-Za-z0-9_-]{43}$/;

/**
 * Decode a raw 32-byte Ed25519 public key from unpadded base64url.
 * Throws if the input is not exactly 43 base64url characters / 32 bytes.
 */
export function decodeEd25519PublicKey(b64url: string): Uint8Array {
  if (typeof b64url !== 'string' || !RAW_ED25519_KEY_B64URL.test(b64url)) {
    throw new Error('Ed25519 public key must be 43 unpadded base64url characters (32 bytes)');
  }
  const bytes = base64urlToBytes(b64url);
  if (bytes.length !== 32) {
    throw new Error(`Ed25519 public key must decode to 32 bytes, got ${bytes.length}`);
  }
  return bytes;
}

/** Encode bytes as unpadded base64url. */
export function bytesToBase64url(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64urlToBytes(b64url: string): Uint8Array {
  const base64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
