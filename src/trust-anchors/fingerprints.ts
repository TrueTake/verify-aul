/**
 * Pinned SubjectKeyIdentifier (SKI) fingerprints for bundled trust anchor PEM files.
 *
 * At module load time, `core.ts` parses each bundled PEM, extracts its SKI,
 * computes SHA-256(SKI bytes), and compares against this map. A mismatch aborts
 * verification with a loud error — defense against silent supply-chain substitution.
 *
 * To update: fetch the new cert, run:
 *   openssl x509 -in cert.pem -text -noout | grep -A1 "Subject Key Identifier"
 * then compute SHA-256 of the raw SKI bytes (colon-separated hex → binary → SHA-256).
 *
 * Keys match the filename under src/trust-anchors/ (without path).
 */
export const TRUST_ANCHOR_FINGERPRINTS: Record<string, string> = {
  // FreeTSA Root CA — SKI: FA:55:0D:8C:34:66:51:43:4C:F7:E7:B3:A7:6C:95:AF:7A:E6:A4:97
  'freetsa.pem': '3b49a197a9f98d5ee1124d19bf591e5677a799b230758c1d195db9983537aaf0',

  // DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1 — SKI: EF:6F:53:4A:E9:E4:06:7C:7A:CA:E2:90:56:F6:2F:D4:49:EC:CB:4E
  'digicert.pem': '31d175c72e228ccb450e456e403748a791acfeccef8fe9dece96031446f9d7d8',
};
