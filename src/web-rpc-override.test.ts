/**
 * Drives the hosted verifier page (`web/main.ts`, `web/bundle-input.ts`,
 * `web/verification-report.ts`) with verification itself mocked.
 *
 * Pins two things: an invalid custom Solana RPC URL stops the attempt instead
 * of falling back to the default endpoint, and only the latest drop or pick
 * writes the report. It lives under `src/` because that is where the test
 * runner looks; a hand-written `document` stand-in is enough — no DOM library.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { VerificationResult } from './types.js';

const { verifyBundle } = vi.hoisted(() => ({ verifyBundle: vi.fn() }));
vi.mock('./index.js', () => ({ verifyBundle }));

type Listener = (event: unknown) => void;

interface FakeFile {
  name: string;
  size: number;
  text(): Promise<string>;
}

function fakeElement() {
  const listeners: Record<string, Listener> = {};
  const attributes: Record<string, string> = {};
  const el = {
    hidden: true,
    dataset: {} as Record<string, string>,
    textContent: '',
    innerHTML: '',
    className: '',
    value: '',
    children: [] as unknown[],
    attributes,
    appendChild(child: unknown) {
      el.children.push(child);
    },
    setAttribute(name: string, value: string) {
      attributes[name] = value;
    },
    click() {},
    addEventListener(type: string, listener: Listener) {
      listeners[type] = listener;
    },
    fire(type: string, event?: unknown) {
      listeners[type]!(event);
    },
  };
  return el;
}

/**
 * Behaves like a browser's file input: picking the file that is still selected
 * fires no `change`, and setting `value` to '' drops the selection.
 */
function fakeFileInput() {
  let value = '';
  const el = Object.defineProperty(
    Object.assign(fakeElement(), {
      files: [] as FakeFile[],
      pick(file: FakeFile) {
        const path = `C:\\fakepath\\${file.name}`;
        if (value === path) return;
        value = path;
        el.files = [file];
        el.fire('change');
      },
    }),
    'value',
    {
      get: () => value,
      set: (next: string) => {
        value = next;
        if (next === '') el.files = [];
      },
    },
  );
  return el;
}

let dropZone: ReturnType<typeof fakeElement>;
let fileInput: ReturnType<typeof fakeFileInput>;
let rpcInput: ReturnType<typeof fakeElement>;
let verdict: ReturnType<typeof fakeElement>;
let rpcUsed: ReturnType<typeof fakeElement>;
const original = Object.getOwnPropertyDescriptor(globalThis, 'document');

beforeEach(async () => {
  dropZone = fakeElement();
  fileInput = fakeFileInput();
  rpcInput = fakeElement();
  verdict = fakeElement();
  rpcUsed = fakeElement();
  const elements: Record<string, unknown> = {
    'report-section': fakeElement(),
    verdict,
    checks: fakeElement(),
    'rpc-used': rpcUsed,
    'producer-claims': fakeElement(),
    'drop-zone': dropZone,
    'file-input': fileInput,
    'solana-rpc': rpcInput,
  };
  Object.defineProperty(globalThis, 'document', {
    configurable: true,
    value: {
      readyState: 'complete',
      getElementById: (id: string) => elements[id] ?? null,
      createElement: () => fakeElement(),
      addEventListener: () => {},
    },
  });
  verifyBundle.mockReset();
  // The page wires itself on import, so each test imports it afresh.
  vi.resetModules();
  await import('../web/main.js');
});

afterEach(() => {
  if (original) Object.defineProperty(globalThis, 'document', original);
  else delete (globalThis as { document?: unknown }).document;
  vi.restoreAllMocks();
});

const BUNDLE = { event_hash: 'ab'.repeat(32) };

function fakeFile(
  name = 'bundle.json',
  text: () => Promise<string> = async () => JSON.stringify(BUNDLE),
): FakeFile {
  return { name, size: 100, text };
}

function result(verdict: VerificationResult['verdict'], rpc = ''): VerificationResult {
  return { verdict, rpc_endpoint_used: rpc, checks: [] };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const flush = () => new Promise((r) => setTimeout(r, 0));

async function drop(...files: FakeFile[]): Promise<void> {
  dropZone.fire('drop', { preventDefault() {}, dataTransfer: { files } });
  await flush();
}

async function pick(file: FakeFile): Promise<void> {
  fileInput.pick(file);
  await flush();
}

/** Drops a file whose verification stays in progress until the test ends it. */
async function startPending() {
  const pending = deferred<VerificationResult>();
  verifyBundle.mockReturnValueOnce(pending.promise);
  await drop(fakeFile());
  return pending;
}

const PASS = /^PASS /;
const URL_ERROR = /^ERROR — Invalid Solana RPC URL:/;

describe('hosted verifier custom Solana RPC URL', () => {
  it.each(['example.com', 'https://'])('stops on the malformed URL %j', async (url) => {
    rpcInput.value = url;
    await drop(fakeFile());
    expect(verifyBundle).not.toHaveBeenCalled();
    expect(verdict.textContent).toMatch(URL_ERROR);
    expect(rpcUsed.textContent).toBe('');
  });

  it.each(['http://rpc.example', 'localhost:8899', 'javascript:alert(1)'])(
    'stops on the non-https URL %j',
    async (url) => {
      rpcInput.value = url;
      await drop(fakeFile());
      expect(verifyBundle).not.toHaveBeenCalled();
      expect(verdict.textContent).toBe(
        'ERROR — Invalid Solana RPC URL: URL must use https://',
      );
      expect(rpcUsed.textContent).toBe('');
    },
  );

  it('replaces an earlier report with the error', async () => {
    verifyBundle.mockResolvedValue(result('pass', 'https://api.mainnet-beta.solana.com'));
    await drop(fakeFile());
    expect(verdict.textContent).toMatch(PASS);
    expect(rpcUsed.textContent).not.toBe('');

    rpcInput.value = 'http://rpc.example';
    await drop(fakeFile());
    expect(verdict.textContent).toMatch(URL_ERROR);
    expect(rpcUsed.textContent).toBe('');
  });

  it.each(['', '   '])('uses the default endpoint for the empty field %j', async (url) => {
    verifyBundle.mockResolvedValue(result('pass'));
    rpcInput.value = url;
    await drop(fakeFile());
    expect(verifyBundle).toHaveBeenCalledExactlyOnceWith(BUNDLE, undefined);
    expect(verdict.textContent).toMatch(PASS);
  });

  it('passes a valid https URL to verification', async () => {
    verifyBundle.mockResolvedValue(result('pass'));
    rpcInput.value = 'https://rpc.example';
    await drop(fakeFile());
    expect(verifyBundle).toHaveBeenCalledExactlyOnceWith(BUNDLE, {
      solanaRpcUrl: 'https://rpc.example/',
    });
  });

  const recoveries = [
    { how: 'corrected', url: 'https://rpc.example', options: { solanaRpcUrl: 'https://rpc.example/' } },
    { how: 'cleared', url: '', options: undefined },
  ];

  it.each(recoveries)(
    'verifies the same file picked again once the URL is $how',
    async ({ url, options }) => {
      verifyBundle.mockResolvedValue(result('pass'));
      const file = fakeFile();
      rpcInput.value = 'http://rpc.example';
      await pick(file);
      expect(verdict.textContent).toMatch(URL_ERROR);

      rpcInput.value = url;
      await pick(file);
      expect(verifyBundle).toHaveBeenCalledExactlyOnceWith(BUNDLE, options);
      expect(verdict.textContent).toMatch(PASS);
    },
  );

  it.each(recoveries)(
    'verifies the same file dropped again once the URL is $how',
    async ({ url, options }) => {
      verifyBundle.mockResolvedValue(result('pass'));
      const file = fakeFile();
      rpcInput.value = 'http://rpc.example';
      await drop(file);
      expect(verdict.textContent).toMatch(URL_ERROR);

      rpcInput.value = url;
      await drop(file);
      expect(verifyBundle).toHaveBeenCalledExactlyOnceWith(BUNDLE, options);
      expect(verdict.textContent).toMatch(PASS);
    },
  );
});

describe('hosted verifier overlapping attempts', () => {
  it('keeps the URL error when an earlier verification finishes late', async () => {
    const first = await startPending();
    rpcInput.value = 'http://rpc.example';
    await drop(fakeFile());

    first.resolve(result('pass'));
    await flush();
    expect(verdict.textContent).toMatch(URL_ERROR);
  });

  it('keeps the URL error when an earlier verification fails late, and logs it', async () => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => {});
    const first = await startPending();
    rpcInput.value = 'http://rpc.example';
    await drop(fakeFile());

    const failure = new Error('late failure');
    first.reject(failure);
    await flush();
    expect(verdict.textContent).toMatch(URL_ERROR);
    expect(log).toHaveBeenCalledWith('[verify-aul] verification threw:', failure);
  });

  type Read = ReturnType<typeof deferred<string>>;
  const lateReads = [
    { how: 'with valid JSON', end: (read: Read) => read.resolve(JSON.stringify(BUNDLE)) },
    { how: 'with invalid JSON', end: (read: Read) => read.resolve('{') },
    { how: 'in failure', end: (read: Read) => read.reject(new Error('unreadable')) },
  ];

  it.each(lateReads)('ignores an earlier file read that ends late $how', async ({ end }) => {
    const read = deferred<string>();
    await drop(fakeFile('slow.json', () => read.promise));
    verifyBundle.mockResolvedValue(result('pass'));
    await drop(fakeFile());

    end(read);
    await flush();
    expect(verdict.textContent).toMatch(PASS);
    expect(verifyBundle).toHaveBeenCalledTimes(1);
    expect(dropZone.attributes['aria-invalid']).toBe('false');
  });

  it('does not verify an earlier file read after a URL error, even with the field cleared', async () => {
    const read = deferred<string>();
    await drop(fakeFile('slow.json', () => read.promise));
    rpcInput.value = 'http://rpc.example';
    await drop(fakeFile());
    rpcInput.value = '';

    read.resolve(JSON.stringify(BUNDLE));
    await flush();
    expect(verdict.textContent).toMatch(URL_ERROR);
    expect(verifyBundle).not.toHaveBeenCalled();
  });

  it('drops an earlier verdict while the newer file is still being read', async () => {
    const first = await startPending();
    const read = deferred<string>();
    await drop(fakeFile('slow.json', () => read.promise));

    first.resolve(result('fail'));
    await flush();
    expect(verdict.textContent).toBe('');

    verifyBundle.mockResolvedValue(result('pass'));
    read.resolve(JSON.stringify(BUNDLE));
    await flush();
    expect(verdict.textContent).toMatch(PASS);
  });

  it('keeps the file error of a newer unreadable file', async () => {
    const first = await startPending();
    await drop(fakeFile('broken.json', async () => '{'));

    first.resolve(result('pass'));
    await flush();
    expect(verdict.textContent).toMatch(/^ERROR — Invalid JSON:/);
  });

  it('shows the second result when it finishes before the first', async () => {
    const first = await startPending();
    const second = await startPending();

    second.resolve(result('pass'));
    await flush();
    first.resolve(result('fail'));
    await flush();
    expect(verdict.textContent).toMatch(PASS);
  });

  it('shows the second result when it finishes after the first', async () => {
    const first = await startPending();
    const second = await startPending();

    first.resolve(result('fail'));
    await flush();
    expect(verdict.textContent).toBe('');
    second.resolve(result('pass'));
    await flush();
    expect(verdict.textContent).toMatch(PASS);
  });

  it('is not superseded by a drop that carries no file', async () => {
    const first = await startPending();
    await drop();

    first.resolve(result('pass'));
    await flush();
    expect(verdict.textContent).toMatch(PASS);
  });

  it('is not superseded by typing in the URL field', async () => {
    const first = await startPending();
    rpcInput.value = 'http://rpc.example';

    first.resolve(result('pass'));
    await flush();
    expect(verdict.textContent).toMatch(PASS);
  });
});
