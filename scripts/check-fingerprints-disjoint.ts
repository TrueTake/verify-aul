#!/usr/bin/env node
/**
 * Production / fixtures disjointness check.
 *
 * Asserts that the production trust-anchor fingerprint set and the fixtures
 * fingerprint set have empty intersection, and likewise that no fixtures
 * ledger signing key appears among the pinned production signing keys. Defends against a silent bug
 * where a fixtures fingerprint accidentally bleeds into the production pin
 * map — a verifier running the test suite would otherwise pollute its
 * production trust set.
 *
 * Runs programmatically, not via grep.
 */

import { decodeEd25519PublicKey } from '../src/ed25519.js';
import { signingKeyId } from '../src/signing-keys.js';
import { TRUST_ANCHOR_FINGERPRINTS } from '../src/trust-anchors/fingerprints.js';
import { SIGNING_KEYS } from '../src/trust-anchors/signing-keys.js';
import { TRUST_ANCHOR_FINGERPRINTS_FIXTURES } from '../spec/fixtures-trust-anchors/fingerprints.js';
import {
  FIXTURES_SIGNING_KEYS,
  FIXTURES_UNTRUSTED_PUBLIC_KEY,
} from '../spec/fixtures-trust-anchors/signing-keys.js';

/**
 * Public keys that must never be pinned as production signing keys, beyond
 * the spec fixtures: the TrueTake platform's software signer, used in CI and
 * local development, derives its key from a fixed seed that is in the
 * platform's source. Anyone with that source can sign with it.
 */
const KNOWN_NON_PRODUCTION_SIGNING_KEYS = [
  '0-_pp2ekKYvQxs5tsVW78fgT8aIKPx7Oc5qW2O0QHJ4', // platform software signer (dev/CI)
];

function reportOverlap(what: string, overlap: string[]): number {
  if (overlap.length === 0) return 0;
  console.error(`✗ ${what} sets are NOT disjoint. Overlapping values:`);
  for (const v of overlap) {
    console.error(`  ${v}`);
  }
  console.error(
    `\nThis is a critical bug: a fixtures ${what.toLowerCase()} must never be in the production pin set.`,
  );
  return 1;
}

function main(): number {
  const prodValues = new Set(Object.values(TRUST_ANCHOR_FINGERPRINTS));
  const fixturesValues = new Set(Object.values(TRUST_ANCHOR_FINGERPRINTS_FIXTURES));
  let failures = reportOverlap(
    'Fingerprint',
    [...fixturesValues].filter((v) => prodValues.has(v)),
  );
  if (failures === 0) {
    console.log(
      `✓ Fingerprint sets are disjoint (production: ${prodValues.size}, fixtures: ${fixturesValues.size}).`,
    );
  }

  // Signing keys: the fixtures keys have PUBLIC private seeds. One of them in
  // the production pin set would let anyone forge a passing bundle.
  const prodKeys = new Set(Object.values(SIGNING_KEYS).map((k) => k.publicKeyBase64Url));
  const prodKeyIds = new Set(Object.keys(SIGNING_KEYS));
  const fixturesKeys = [
    ...FIXTURES_SIGNING_KEYS.map((k) => k.publicKeyBase64Url),
    FIXTURES_UNTRUSTED_PUBLIC_KEY,
    ...KNOWN_NON_PRODUCTION_SIGNING_KEYS,
  ];
  const keyOverlap = fixturesKeys.filter((k) => prodKeys.has(k));
  failures += reportOverlap('Signing key', keyOverlap);

  // Key ids, compared like with like: each fixtures / non-production key's
  // 16-char id is derived from its public key and looked up among the ids the
  // production keys are pinned under. A bundle selects its key by id, so a
  // shared id would be a production pin a non-production key answers to.
  const fixturesKeyIds = fixturesKeys.map((k) => signingKeyId(decodeEd25519PublicKey(k)));
  const keyIdOverlap = fixturesKeyIds.filter((id) => prodKeyIds.has(id));
  failures += reportOverlap('Signing key id', keyIdOverlap);

  if (keyOverlap.length === 0 && keyIdOverlap.length === 0) {
    console.log(
      `✓ Signing-key sets and key ids are disjoint (production: ${prodKeys.size}, fixtures + known non-production: ${fixturesKeys.length}).`,
    );
  }

  return failures > 0 ? 1 : 0;
}

const isDirectInvocation = import.meta.url === `file://${process.argv[1]}`;
if (isDirectInvocation) {
  process.exit(main());
}
