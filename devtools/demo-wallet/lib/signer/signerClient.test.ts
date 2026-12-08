import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { SignerClient } from "./signerClient";

/** A worker that keeps what the page posts and lets the test answer, or fail, by hand. */
class FakeWorker {
  static last: FakeWorker | undefined;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onerror: ((event: { message: string; preventDefault: () => void }) => void) | null = null;
  onmessageerror: (() => void) | null = null;
  readonly posted: { id: number; op: string }[] = [];
  terminated = false;

  constructor() {
    FakeWorker.last = this;
  }

  postMessage(message: { id: number; op: string }): void {
    this.posted.push(message);
  }

  terminate(): void {
    this.terminated = true;
  }
}

function worker(): FakeWorker {
  if (FakeWorker.last === undefined) throw new Error("no worker was made");
  return FakeWorker.last;
}

describe("SignerClient", () => {
  beforeEach(() => {
    FakeWorker.last = undefined;
    vi.stubGlobal("Worker", FakeWorker);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("answers each call with the worker's answer to its id", async () => {
    const client = new SignerClient();
    const first = client.seedLength("SLH-BLAKE2s-128s");
    const second = client.seedLength("SLH-DSA-SHA2-128s");
    expect(worker().posted.map((message) => [message.id, message.op])).toEqual([
      [1, "seedLength"],
      [2, "seedLength"],
    ]);
    worker().onmessage?.({ data: { id: 2, ok: true, value: 48 } });
    worker().onmessage?.({ data: { id: 1, ok: false, error: "unknown scheme" } });
    await expect(second).resolves.toBe(48);
    await expect(first).rejects.toThrow("unknown scheme");
  });

  it("fails the pending call and every later one once the worker fails to load", async () => {
    const client = new SignerClient();
    const pending = client.seedLength("SLH-BLAKE2s-128s");
    worker().onerror?.({ message: "", preventDefault: () => {} });
    await expect(pending).rejects.toThrow("the signer did not load: its script failed");
    // Not posted to a worker that will never answer.
    await expect(client.seedLength("SLH-BLAKE2s-128s")).rejects.toThrow("the signer did not load: its script failed");
    expect(worker().posted).toHaveLength(1);
    expect(worker().terminated).toBe(true);
  });

  it("fails the pending calls on an answer it cannot read, and still answers later ones", async () => {
    const client = new SignerClient();
    const pending = client.seedLength("SLH-BLAKE2s-128s");
    worker().onmessageerror?.();
    await expect(pending).rejects.toThrow("the signer's answer could not be read");
    const later = client.seedLength("SLH-BLAKE2s-128s");
    worker().onmessage?.({ data: { id: 2, ok: true, value: 48 } });
    await expect(later).resolves.toBe(48);
  });

  it("fails every call after it is stopped", async () => {
    const client = new SignerClient();
    client.terminate();
    await expect(client.seedLength("SLH-BLAKE2s-128s")).rejects.toThrow("the signer stopped");
    expect(worker().posted).toEqual([]);
  });
});
