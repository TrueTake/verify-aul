/**
 * Verdict + per-check report rendering.
 *
 * Mirrors the result shape returned by `verifyBundle`. aria-live on the
 * verdict means screen readers announce the outcome on status change.
 */

import type { VerificationResult } from '../src/index.js';

// The labels say what the verdict establishes and no more. This page calls
// `verifyBundle` with no extra signing keys, so a non-fail verdict means the
// event hash was signed by a TrueTake production ledger key pinned in the
// package. A Tier 1 proof shows that for a hash; only a Tier 2 bundle also
// shows the event's contents. PARTIAL covers every way the anchoring can fall
// short without a check failing: still pending, a provider the bundle says
// failed at issuance (an unsigned claim), a Solana RPC endpoint that gave no answer (the anchor is listed
// as skipped), or no Solana anchor from TrueTake's anchoring wallet (the
// `issuer_anchor` entry in the check list says which). PASS means every anchor
// the bundle carries verified, not that any particular provider anchored it:
// the bundle chooses its anchors, and the producer-claims line says so.
const VERDICT_LABEL: Record<VerificationResult['verdict'], string> = {
  pass: 'PASS — signed by TrueTake’s ledger key; every anchor in the bundle verified',
  partial:
    'PARTIAL — signed by TrueTake’s ledger key; anchoring incomplete, not checked, or not tied to TrueTake’s anchoring wallet',
  fail: 'FAIL — not verified',
};

export function renderReport(result: VerificationResult): void {
  const section = document.getElementById('report-section');
  const verdictEl = document.getElementById('verdict');
  const checksEl = document.getElementById('checks');
  const rpcEl = document.getElementById('rpc-used');

  if (!section || !verdictEl || !checksEl || !rpcEl) return;

  section.hidden = false;

  verdictEl.dataset['verdict'] = result.verdict;
  verdictEl.textContent = VERDICT_LABEL[result.verdict] ?? result.verdict;

  checksEl.innerHTML = '';
  for (const check of result.checks) {
    const li = document.createElement('li');

    const status = document.createElement('span');
    status.className = 'status';
    status.dataset['status'] = check.status;
    status.textContent = check.status;
    li.appendChild(status);

    const wrap = document.createElement('div');

    const name = document.createElement('span');
    name.className = 'check-name';
    name.textContent = check.check;
    wrap.appendChild(name);

    if (check.details) {
      const details = document.createElement('span');
      details.className = 'check-details';
      details.textContent = check.details;
      wrap.appendChild(details);
    }

    li.appendChild(wrap);
    checksEl.appendChild(li);
  }

  rpcEl.textContent = result.rpc_endpoint_used
    ? `Solana RPC: ${result.rpc_endpoint_used}`
    : '';

  // Optional element: bundle-supplied text, so textContent only.
  const claimsEl = document.getElementById('producer-claims');
  if (claimsEl) claimsEl.textContent = result.producer_claims?.note ?? '';
}

export function renderError(message: string): void {
  const section = document.getElementById('report-section');
  const verdictEl = document.getElementById('verdict');
  const checksEl = document.getElementById('checks');
  const rpcEl = document.getElementById('rpc-used');

  if (!section || !verdictEl || !checksEl || !rpcEl) return;

  section.hidden = false;
  verdictEl.dataset['verdict'] = 'fail';
  verdictEl.textContent = `ERROR — ${message}`;
  checksEl.innerHTML = '';
  rpcEl.textContent = '';
  const claimsEl = document.getElementById('producer-claims');
  if (claimsEl) claimsEl.textContent = '';
}
