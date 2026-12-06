/// <reference lib="webworker" />
/**
 * The signer worker: loads the signer's WebAssembly, holds the keys it loaded, and answers the
 * page's requests one at a time, so a signature never blocks the page.
 *
 * The worker does not keep a key from the page. The page holds the seed of every account made
 * in the browser (in memory, and unencrypted in `localStorage`) and sends it with each request;
 * the worker derives the signing key from it once and keeps that. These are devnet keys.
 */

import init, {
  WalletKey,
  blockGasLimit,
  decodeTransaction,
  previewTransfer,
  seedLength,
} from "../../signer-pkg/demo_wallet_signer.js";
import { type KeyRef, keyName } from "../accounts";
import type { KeyInfo, SignerRequest, SignerResponse } from "./protocol";

const scope = self as unknown as DedicatedWorkerGlobalScope;
const ready = init({ module_or_path: "/signer/demo_wallet_signer_bg.wasm" });
const keys = new Map<string, WalletKey>();

function loadKey(ref: KeyRef): { key: WalletKey; loadMs: number } {
  const name = keyName(ref);
  const held = keys.get(name);
  if (held !== undefined) {
    return { key: held, loadMs: 0 };
  }
  const started = performance.now();
  const key =
    ref.kind === "funded"
      ? WalletKey.funded(BigInt(ref.network), ref.index, ref.scheme)
      : WalletKey.fromSeed(ref.scheme, ref.seed);
  const loadMs = performance.now() - started;
  keys.set(name, key);
  return { key, loadMs };
}

function handle(request: SignerRequest): unknown {
  switch (request.op) {
    case "loadKey": {
      const { key, loadMs } = loadKey(request.key);
      const info: KeyInfo = { address: key.address, publicKey: key.publicKey, scheme: key.scheme, loadMs };
      return info;
    }
    case "signTransfer": {
      const { key } = loadKey(request.key);
      const started = performance.now();
      const signed = JSON.parse(key.signTransfer(JSON.stringify(request.request)));
      return { ...signed, signingMs: performance.now() - started };
    }
    case "previewTransfer":
      return JSON.parse(
        previewTransfer(
          request.sender,
          JSON.stringify(request.request),
          request.numCreatedRecords,
          request.basePrice,
          request.balance,
        ),
      );
    case "decodeTransaction":
      return JSON.parse(decodeTransaction(request.raw));
    case "seedLength":
      return seedLength(request.scheme);
    case "blockGasLimit":
      // A u64 crosses as a BigInt; 30,000,000 fits a number exactly.
      return Number(blockGasLimit());
  }
}

scope.onmessage = async (event: MessageEvent<SignerRequest>) => {
  const request = event.data;
  let response: SignerResponse;
  try {
    await ready;
    response = { id: request.id, ok: true, value: handle(request) };
  } catch (error) {
    response = {
      id: request.id,
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    };
  }
  scope.postMessage(response);
};
