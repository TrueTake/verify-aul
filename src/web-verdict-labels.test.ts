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
    expect(el.textContent).toBe('PASS — signed by TrueTake’s ledger key; all anchors verified');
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

  it('an anchor the RPC gave no answer for is listed as skipped, with the reason', () => {
    renderReport({
      verdict: 'partial',
      rpc_endpoint_used: 'https://rpc.example',
      checks: [
        { check: 'server_signature', status: 'pass' },
        { check: 'anchor:solana', status: 'skip', details: 'solana anchor not checked: HTTP 503' },
      ],
    });
    const row = elements['checks']!.children[1]!;
    expect(row.children[0]).toMatchObject({ textContent: 'skip', dataset: { status: 'skip' } });
    expect(row.children[1]!.children.map((c) => c.textContent)).toEqual([
      'anchor:solana',
      'solana anchor not checked: HTTP 503',
    ]);
  });
});
