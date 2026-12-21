/**
 * Pins the hosted verifier's verdict labels (`web/verification-report.ts`).
 *
 * The label is the one line most people read, and it makes a claim about
 * what was established. It lives under `src/` because that is where the test
 * runner looks; the module touches `document` only inside its functions, so a
 * minimal stand-in for the four elements it writes to is enough — no DOM
 * library.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { renderReport } from '../web/verification-report.js';
import {
  asSigningKey,
  mockSolanaAnchor,
  mockSolanaRpc,
  signBundle,
  singleLeafRoot,
  testKey,
  withFetch,
} from './__test-utils__/signed-bundles.js';
import { verifyBundle } from './core.js';
import type { VerificationResult } from './types.js';

interface FakeElement {
  hidden: boolean;
  dataset: Record<string, string>;
  textContent: string;
  innerHTML: string;
  className: string;
  children: FakeElement[];
  appendChild(child: FakeElement): void;
}

function fakeElement(): FakeElement {
  const el: FakeElement = {
    hidden: true,
    dataset: {},
    textContent: '',
    innerHTML: '',
    className: '',
    children: [],
    appendChild(child) {
      el.children.push(child);
    },
  };
  return el;
}

let elements: Record<string, FakeElement>;
const original = Object.getOwnPropertyDescriptor(globalThis, 'document');

beforeEach(() => {
  elements = {
    'report-section': fakeElement(),
    verdict: fakeElement(),
    checks: fakeElement(),
    'rpc-used': fakeElement(),
  };
  Object.defineProperty(globalThis, 'document', {
    configurable: true,
    value: {
      getElementById: (id: string) => elements[id] ?? null,
      createElement: () => fakeElement(),
    },
  });
});

afterEach(() => {
  if (original) Object.defineProperty(globalThis, 'document', original);
  else delete (globalThis as { document?: unknown }).document;
});

function render(verdict: VerificationResult['verdict']): FakeElement {
  renderReport({
    verdict,
    rpc_endpoint_used: '',
    checks: [{ check: 'server_signature', status: verdict === 'fail' ? 'fail' : 'pass' }],
  });
  return elements['verdict']!;
}

describe('hosted verifier verdict labels', () => {
  it('PASS says who signed and that the anchors verified', () => {
    const el = render('pass');
    expect(el.textContent).toBe(
      'PASS — signed by TrueTake’s ledger key; every anchor in the bundle verified',
    );
    expect(el.dataset['verdict']).toBe('pass');
  });

  it('PARTIAL covers anchoring that is incomplete, not checked, or not tied to TrueTake’s wallet', () => {
    const el = render('partial');
    expect(el.textContent).toBe(
      'PARTIAL — signed by TrueTake’s ledger key; anchoring incomplete, not checked, or not tied to TrueTake’s anchoring wallet',
    );
    expect(el.dataset['verdict']).toBe('partial');
  });

  it('FAIL claims nothing', () => {
    const el = render('fail');
    expect(el.textContent).toBe('FAIL — not verified');
    expect(el.dataset['verdict']).toBe('fail');
  });

  it('a capped bundle shows the issuer_anchor entry that explains its PARTIAL', () => {
    renderReport({
      verdict: 'partial',
      rpc_endpoint_used: '',
      checks: [
        { check: 'server_signature', status: 'pass' },
        { check: 'issuer_anchor', status: 'skip', details: 'not tied' },
      ],
    });
    const row = elements['checks']!.children[1]!;
    expect(row.children[0]).toMatchObject({ textContent: 'skip', dataset: { status: 'skip' } });
    expect(row.children[1]!.children.map((c) => c.textContent)).toEqual(['issuer_anchor', 'not tied']);
  });

  it('an anchor the RPC gave no answer for is listed as skipped, with the reason', async () => {
    // The details are the verifier's own, from a real run against an endpoint
    // that only returns HTTP 503 — not a string written for this test.
    const key = await testKey('web labels');
    const eventHash = 'ab'.repeat(32);
    const root = singleLeafRoot(eventHash);
    const bundle = await signBundle(
      {
        bundle_schema_version: 1,
        status: 'confirmed',
        event_hash: eventHash,
        merkle_proof: { leaf_index: 0, siblings: [], root },
        anchors: [mockSolanaAnchor({ memo: root })],
        partial_anchors_reason: [],
      },
      key,
    );
    const result = await withFetch(mockSolanaRpc({ sequence: ['http-503'] }), () =>
      verifyBundle(bundle, { signingKeys: [asSigningKey(key)], solanaRpcUrl: 'https://rpc.example' }),
    );
    expect(result.verdict).toBe('partial');
    const index = result.checks.findIndex((c) => c.check === 'anchor:solana');
    const details = result.checks[index]!.details!;
    expect(details).toBe('not checked: HTTP 503 (3 attempts) — re-run or use another RPC endpoint');

    renderReport(result);
    expect(elements['verdict']!.dataset['verdict']).toBe('partial');
    const row = elements['checks']!.children[index]!;
    expect(row.children[0]).toMatchObject({ textContent: 'skip', dataset: { status: 'skip' } });
    expect(row.children[1]!.children.map((c) => c.textContent)).toEqual(['anchor:solana', details]);
  });
});

describe('hosted verifier producer claims', () => {
  const note =
    "Unsigned claims made by the bundle's producer, not covered by the ledger signature: the bundle names the anchor providers tsa_freetsa and reports no failed providers in partial_anchors_reason. Only the anchor checks listed are verified; the verdict does not show that any particular provider anchored this bundle.";

  it('prints the unsigned-claims note as plain text when the element is present', () => {
    elements['producer-claims'] = fakeElement();
    renderReport({
      verdict: 'pass',
      rpc_endpoint_used: '',
      checks: [{ check: 'server_signature', status: 'pass' }],
      producer_claims: { providers: ['tsa_freetsa'], partial_anchors_reason: [], note },
    });
    expect(elements['producer-claims']!.textContent).toBe(note);
    expect(elements['producer-claims']!.innerHTML).toBe('');
  });

  it('still renders the verdict when the page has no producer-claims element', () => {
    renderReport({
      verdict: 'pass',
      rpc_endpoint_used: '',
      checks: [{ check: 'server_signature', status: 'pass' }],
      producer_claims: { providers: ['tsa_freetsa'], partial_anchors_reason: [], note },
    });
    expect(elements['verdict']!.dataset['verdict']).toBe('pass');
  });
});
