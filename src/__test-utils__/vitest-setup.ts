/**
 * Runs before every test file. The Solana RPC call waits between retries
 * (1 s, then 3 s); tests that exercise the retry path would otherwise sleep
 * through those waits. Only the waits are removed — the attempt count and
 * every acceptance rule are the production ones.
 */
import { _setSolanaRpcPolicyForTests } from '../solana.js';

_setSolanaRpcPolicyForTests({ backoffMs: [0] });
