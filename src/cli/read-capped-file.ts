/**
 * Size-capped file reader shared by the `bundle`, `proof` and `verify-field`
 * subcommands. Spec §10.10: verifiers MUST cap input size before parsing, and
 * the reference CLI refuses payloads larger than 10 MB per file.
 */

import { open, stat } from 'node:fs/promises';
import { resolve } from 'node:path';

/** 10 MB cap per input file (spec §10.10). A file of exactly this size is allowed. */
export const MAX_INPUT_FILE_BYTES = 10 * 1024 * 1024;

export type ReadError = { error: string; exitCode: 1 | 2 };

/**
 * Stat + read a UTF-8 text file, enforcing the cap on the bytes actually read:
 * the file may grow after the stat, or report a size of 0 and never end.
 */
export async function readCappedTextFile(
  label: string,
  path: string,
): Promise<{ body: string } | ReadError> {
  const absPath = resolve(path);
  let stats: Awaited<ReturnType<typeof stat>>;
  try {
    stats = await stat(absPath);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { error: `could not stat ${label} file: ${msg}`, exitCode: 2 };
  }
  if (stats.size > MAX_INPUT_FILE_BYTES) {
    return {
      error: `${label} file exceeds 10 MB cap (${stats.size} bytes); refusing to read`,
      exitCode: 2,
    };
  }

  // One byte more than the cap, so an over-limit read is detectable. Not sized
  // from `stats.size`, which does not bound what the file will yield.
  const buf = Buffer.alloc(MAX_INPUT_FILE_BYTES + 1);
  let total = 0;
  try {
    const fh = await open(absPath, 'r');
    try {
      while (total <= MAX_INPUT_FILE_BYTES) {
        // Position `null` reads sequentially; an explicit offset would fail on
        // pipes (`/dev/stdin`, `<(...)`).
        const { bytesRead } = await fh.read(buf, total, buf.length - total, null);
        if (bytesRead === 0) break;
        total += bytesRead;
      }
    } finally {
      await fh.close().catch(() => undefined);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { error: `could not read ${label} file: ${msg}`, exitCode: 2 };
  }
  if (total > MAX_INPUT_FILE_BYTES) {
    return {
      error: `${label} file exceeds 10 MB cap (more than ${MAX_INPUT_FILE_BYTES} bytes read); refusing to read`,
      exitCode: 2,
    };
  }
  return { body: buf.toString('utf-8', 0, total) };
}
