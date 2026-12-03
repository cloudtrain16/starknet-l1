/**
 * The browser storage the wallet keeps: per-viewer conveniences and its own log, each under a
 * key that names the network, so two devnets never mix. Every access is guarded: storage can be
 * missing or refuse writes (a private window), and the wallet works without it.
 */

const PREFIX = "spq-demo-wallet";

/**
 * The storage key of `name` on the network with `networkId` whose chain is `chainTag`: its
 * genesis hash, so a devnet that starts over starts with an empty wallet.
 */
export function networkKey(networkId: number, chainTag: string, name: string): string {
  return `${PREFIX}:${networkId}:${chainTag}:${name}`;
}

/** The key of a setting that does not depend on the network. */
export function globalKey(name: string): string {
  return `${PREFIX}:${name}`;
}

export function loadJson<T>(key: string, fallback: T): T {
  try {
    const text = window.localStorage.getItem(key);
    return text === null ? fallback : (JSON.parse(text) as T);
  } catch {
    return fallback;
  }
}

export function saveJson(key: string, value: unknown): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage is full or refused: the wallet goes on with what it holds in memory.
  }
}
