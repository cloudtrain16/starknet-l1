/**
 * Waits until the chain's tip is no longer `previousHash`, polling `readTip` every `pollMs`, and
 * fails once `timeoutMs` has passed: a wait on the chain always has a deadline. `sleep` and
 * `now` are the clock; tests pass their own.
 */
export async function waitForNewTip(
  readTip: () => Promise<{ hash: string }>,
  previousHash: string,
  timeoutMs: number,
  pollMs = 2_000,
  sleep: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  now: () => number = () => Date.now(),
): Promise<void> {
  const deadline = now() + timeoutMs;
  for (;;) {
    const tip = await readTip();
    if (tip.hash !== previousHash) {
      return;
    }
    if (now() >= deadline) {
      throw new Error(`no new block within ${Math.round(timeoutMs / 1000)} s`);
    }
    await sleep(pollMs);
  }
}
