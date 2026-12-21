/**
 * RFC 3161 TimeStampToken parse and CMS signature verification.
 *
 * Isomorphic — uses pkijs + asn1js which rely on WebCrypto (available in Node
 * 18+ as globalThis.crypto, and in all modern browsers). No node:crypto.
 *
 * The TSA token in a verification bundle is stored as a base64-encoded DER
 * TimeStampToken (the CMS ContentInfo wrapping the SignedData). This is the
 * same format stored by server/services/ledger/anchor/tsa-provider.ts.
 *
 * Verification steps:
 * 1. DER-decode the token
 * 2. Parse as TimeStampResp (pkijs reconstructs TimeStampToken from ContentInfo)
 * 3. Extract TSTInfo → messageImprint.hashedMessage
 * 4. Check that hashedMessage matches SHA-256(hex_decode(expectedHashHex))
 * 5. Verify the CMS signature and that the signer's certificate chains to one
 *    of the provided trust anchors (certificates embedded in the token are
 *    untrusted intermediates, never anchors)
 * 6. Require the signer certificate to be a timestamping certificate
 *
 * Important: the messageImprint in the TSA token is a hash of the data that
 * was submitted to the TSA. Per tsa-provider.ts:
 *   const merkleRootBuffer = Buffer.from(merkleRoot, 'hex');
 *   const digest = createHash('sha256').update(merkleRootBuffer).digest();
 * So expectedHashHex is the Merkle root hex, and we verify:
 *   SHA-256(hex_decode(merkleRoot)) === messageImprint.hashedMessage
 */

import * as asn1js from 'asn1js';
import { BufferSourceConverter } from 'pvtsutils';
import * as pkijs from 'pkijs';

import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

const SHA256_OID = '2.16.840.1.101.3.4.2.1';
const EXT_KEY_USAGE_OID = '2.5.29.37';
const ID_KP_TIMESTAMPING_OID = '1.3.6.1.5.5.7.3.8';

// ---------------------------------------------------------------------------
// SKI extraction (used by core.ts for trust anchor pinning)
// ---------------------------------------------------------------------------

/**
 * Extract the SubjectKeyIdentifier bytes from a DER-encoded X.509 certificate.
 * Returns null if the SKI extension is absent.
 */
export function extractSkiBytes(certDer: Uint8Array): Uint8Array | null {
  const asn1 = asn1js.fromBER(toCleanArrayBuffer(certDer));
  if (asn1.offset === -1) return null;

  let cert: pkijs.Certificate;
  try {
    cert = new pkijs.Certificate({ schema: asn1.result });
  } catch {
    return null;
  }
  const skiExt = cert.extensions?.find((e) => e.extnID === '2.5.29.14');
  if (!skiExt) return null;

  const extnValView = skiExt.extnValue.valueBlock.valueHexView;
  const extnValAb = toCleanArrayBuffer(extnValView);
  const inner = asn1js.fromBER(extnValAb);
  if (inner.offset === -1) return null;

  // valueHexView is available on primitive value blocks; cast to access it
  const block = inner.result.valueBlock as { valueHexView?: ArrayBufferView };
  if (!block.valueHexView) return null;
  return new Uint8Array(
    block.valueHexView.buffer,
    block.valueHexView.byteOffset,
    block.valueHexView.byteLength,
  );
}

/**
 * Parse a PEM-encoded certificate (with or without comment lines) into DER bytes.
 */
export function parsePemCert(pem: string): Uint8Array {
  const lines = pem.split(/\r?\n/);
  const b64 = lines
    .filter((l) => l.length > 0 && !l.startsWith('#') && !l.startsWith('-----'))
    .join('');
  return base64ToBytes(b64);
}

// ---------------------------------------------------------------------------
// TSA token verification
// ---------------------------------------------------------------------------

export interface TsaVerifyResult {
  verified: boolean;
  genTime?: Date;
  error?: string;
  /**
   * Hex SHA-256 of the encapsulated TSTInfo octets (the eContent). The CMS
   * signature covers these bytes, so a bundle cannot change them without
   * breaking the signature; two copies of one token that differ only in
   * their outer encoding share this value. Set on every result once the
   * eContent was extracted, pass or fail.
   */
  tstInfoSha256?: string;
}

/**
 * Parse and verify an RFC 3161 TimeStampToken.
 *
 * @param tokenBase64Der - Base64-encoded DER TimeStampToken (ContentInfo wrapping SignedData)
 * @param expectedMerkleRootHex - 64-char hex Merkle root that was submitted to the TSA.
 *   The TSA hashed SHA-256(hex_decode(merkleRoot)) before timestamping; we verify that match.
 * @param trustAnchors - DER-encoded X.509 certificates to use as trust anchors.
 *   The token's signer certificate must chain to one of these; an empty list
 *   fails verification.
 */
export async function verifyTsaToken(
  tokenBase64Der: string,
  expectedMerkleRootHex: string,
  trustAnchors: Uint8Array[],
): Promise<TsaVerifyResult> {
  // 1. Decode the token
  const tokenDer = base64ToBytes(tokenBase64Der);

  // 2. Parse as TimeStampResp
  // The token stored in the bundle is the raw TimeStampToken (ContentInfo),
  // not a full TimeStampResp. We need to reconstruct a minimal TimeStampResp
  // by wrapping the token in a PKIStatusInfo(granted) shell.
  //
  // pkijs.TimeStampResp.fromBER expects the full response DER. Instead, we
  // parse the ContentInfo directly as a SignedData and then verify.
  const contentInfoAsn1 = asn1js.fromBER(toCleanArrayBuffer(tokenDer));
  if (contentInfoAsn1.offset === -1) {
    return { verified: false, error: 'Failed to parse TimeStampToken DER' };
  }

  const contentInfo = new pkijs.ContentInfo({ schema: contentInfoAsn1.result });
  const signedData = new pkijs.SignedData({ schema: contentInfo.content });

  // 3. Extract TSTInfo from encapsulated content
  const eContent = signedData.encapContentInfo.eContent;
  if (!eContent) {
    return { verified: false, error: 'No encapsulated content in TimeStampToken' };
  }

  const tstInfoBytes = toCleanArrayBuffer(eContent.valueBlock.valueHexView);
  const tstInfoSha256 = bytesToHex(sha256(new Uint8Array(tstInfoBytes)));
  const tstInfo = pkijs.TSTInfo.fromBER(tstInfoBytes);

  // 4. Verify messageImprint matches expected Merkle root
  // The server hashed: SHA-256(Buffer.from(merkleRoot, 'hex'))
  const merkleRootBytes = hexToBytes(expectedMerkleRootHex);
  const expectedDigest = sha256(merkleRootBytes);
  const actualDigest = new Uint8Array(
    BufferSourceConverter.toArrayBuffer(
      tstInfo.messageImprint.hashedMessage.valueBlock.valueHexView,
    ),
  );

  if (!bytesEqual(actualDigest, expectedDigest)) {
    return {
      verified: false,
      error: `TSA token messageImprint mismatch: token was timestamped with a different hash`,
      tstInfoSha256,
    };
  }

  // Verify hash algorithm is SHA-256
  const hashAlgOid = tstInfo.messageImprint.hashAlgorithm.algorithmId;
  if (hashAlgOid !== SHA256_OID) {
    return {
      verified: false,
      error: `Unsupported hash algorithm in TSA token: ${hashAlgOid}`,
      tstInfoSha256,
    };
  }

  // 5. Verify the CMS signature AND the signer's certificate chain.
  //
  // `checkChain: true` is what makes the trust anchors mean anything: without
  // it pkijs only checks that the signature matches whichever certificate the
  // token itself embeds, so a token minted by any self-made CA — with any
  // genTime — would verify. The chain must terminate at one of `trustAnchors`.
  // Certificates embedded in the token are used as untrusted intermediates
  // only; they are never added to the trusted set.
  //
  // pkijs validates certificate validity periods at `genTime`, so a token
  // stays verifiable after the TSA's signing certificate expires.
  const trustedCerts = parseTrustAnchors(trustAnchors);
  if (trustedCerts.length === 0) {
    return {
      verified: false,
      error: 'No trust anchors available to verify the TSA token',
      tstInfoSha256,
    };
  }

  const merkleRootAb = toCleanArrayBuffer(merkleRootBytes);

  let signerCert: pkijs.Certificate | undefined;
  try {
    const result = await signedData.verify({
      signer: 0,
      checkChain: true,
      trustedCerts,
      data: merkleRootAb,
      extendedMode: true,
    });
    if (!result.signatureVerified || !result.signerCertificateVerified) {
      return { verified: false, error: 'CMS signature verification failed', tstInfoSha256 };
    }
    signerCert = result.signerCertificate ?? undefined;
  } catch (err) {
    return {
      verified: false,
      error: `CMS signature verification failed: ${errorMessage(err)}`,
      tstInfoSha256,
    };
  }

  // 6. The signer must be a timestamping certificate (RFC 3161 §2.3:
  // extendedKeyUsage is exactly id-kp-timeStamping). Without this, any other
  // certificate issued under a pinned anchor could sign a TSTInfo.
  if (!signerCert || !hasTimeStampingEku(signerCert)) {
    return {
      verified: false,
      error: 'TSA token signer certificate is not a timestamping certificate',
      tstInfoSha256,
    };
  }

  return { verified: true, genTime: tstInfo.genTime, tstInfoSha256 };
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * Parse the caller's trust anchors (DER) into pkijs certificates. This is the
 * complete trusted set for chain validation — nothing from the token is added.
 */
function parseTrustAnchors(trustAnchors: Uint8Array[]): pkijs.Certificate[] {
  const certs: pkijs.Certificate[] = [];
  for (const anchorDer of trustAnchors) {
    try {
      const asn1 = asn1js.fromBER(toCleanArrayBuffer(anchorDer));
      if (asn1.offset !== -1) {
        certs.push(new pkijs.Certificate({ schema: asn1.result }));
      }
    } catch {
      // Skip malformed anchors
    }
  }
  return certs;
}

/** True if the certificate's extendedKeyUsage is exactly `id-kp-timeStamping`. */
function hasTimeStampingEku(cert: pkijs.Certificate): boolean {
  const ext = cert.extensions?.find((e) => e.extnID === EXT_KEY_USAGE_OID);
  if (!ext) return false;
  try {
    const parsed = ext.parsedValue as pkijs.ExtKeyUsage | undefined;
    const purposes = parsed?.keyPurposes;
    return (
      Array.isArray(purposes) && purposes.length === 1 && purposes[0] === ID_KP_TIMESTAMPING_OID
    );
  } catch {
    return false;
  }
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err && typeof err === 'object' && 'message' in err) {
    return String((err as { message: unknown }).message);
  }
  return String(err);
}

/** Ensure an ArrayBuffer is not a slice of a larger buffer (pkijs requires this). */
function toCleanArrayBuffer(view: ArrayBufferLike | Uint8Array): ArrayBuffer {
  if (view instanceof Uint8Array) {
    const ab = new ArrayBuffer(view.byteLength);
    new Uint8Array(ab).set(view);
    return ab;
  }
  // Copy to a fresh ArrayBuffer to avoid slice-aliasing issues
  const ab = new ArrayBuffer(view.byteLength);
  new Uint8Array(ab).set(new Uint8Array(view));
  return ab;
}

function base64ToBytes(b64: string): Uint8Array {
  // Handle base64 with/without padding and any whitespace
  const clean = b64.replace(/\s/g, '');
  const padded = clean.padEnd(clean.length + ((4 - (clean.length % 4)) % 4), '=');

  if (typeof atob !== 'undefined') {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } else {
    return new Uint8Array(Buffer.from(padded, 'base64'));
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
