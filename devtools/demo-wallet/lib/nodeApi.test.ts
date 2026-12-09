import { describe, expect, it } from "vitest";

import {
  EDGE_REFUSED,
  NodeApi,
  NodeApiError,
  TIMED_OUT,
  parseAccount,
  parseBlock,
  parseNetwork,
  parseStatus,
  parseSubmit,
  parseTip,
} from "./nodeApi";

type SentCall = { id: number; method: string; params?: Record<string, unknown> };

/** A fetch that answers each JSON-RPC call in the batch with `answer(method, params)`. */
function nodeFetch(answer: (method: string, params: Record<string, unknown> | undefined) => unknown) {
  const batches: SentCall[][] = [];
  const urls: string[] = [];
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    urls.push(String(url));
    const calls = JSON.parse(String(init?.body)) as SentCall[];
    batches.push(calls);
    const answers = calls.map((call) => ({ jsonrpc: "2.0", id: call.id, ...(answer(call.method, call.params) as object) }));
    return new Response(JSON.stringify(answers), { status: 200 });
  }) as typeof fetch;
  return { batches, urls, fetchImpl };
}

const hash = "0x" + "ab".repeat(32);
const endpoint = "https://node.test/v0";

describe("parsers, on the shapes docs/DEVNET.md lists", () => {
  it("read the network, with null for what a node does not know", () => {
    expect(
      parseNetwork({
        api_version: "0.1.0",
        network_id: 1,
        genesis_hash: hash,
        scheme: "SLH-BLAKE2s-128s",
        tx_format: "transfer",
        block_interval_secs: 60,
        max_future_timestamp_secs: 60,
        funded_accounts: 512,
        node_commit: "1697780",
      }),
    ).toEqual({
      apiVersion: "0.1.0",
      networkId: 1,
      genesisHash: hash,
      scheme: "SLH-BLAKE2s-128s",
      txFormat: "transfer",
      blockIntervalSecs: 60,
      maxFutureTimestampSecs: 60,
      fundedAccounts: 512,
      nodeCommit: "1697780",
    });
    const offDevnet = parseNetwork({ network_id: 7, scheme: "SLH-DSA-SHA2-128s", funded_accounts: null, node_commit: null });
    expect(offDevnet.fundedAccounts).toBeUndefined();
    expect(offDevnet.nodeCommit).toBeUndefined();
  });

  it("read a tip", () => {
    expect(parseTip({ hash, height: 1234, timestamp: 1764750000, next_base_price: "25" })).toEqual({
      hash,
      height: 1234,
      timestamp: 1764750000,
      nextBasePrice: "25",
    });
  });

  it("read an account, with its transaction in the pool or none", () => {
    expect(
      parseAccount("0x01", {
        tip: { hash, height: 1234 },
        address: "0x01",
        exists: true,
        balance: "1000000",
        nonce: 7,
        pool_tx: hash,
      }),
    ).toEqual({ address: "0x01", exists: true, balance: "1000000", nonce: 7, poolTx: hash, tipHeight: 1234, tipHash: hash });
    expect(parseAccount("0x02", { exists: false, balance: "0", nonce: 0, pool_tx: null }).poolTx).toBeUndefined();
  });

  it("refuse an account whose amounts are not decimal strings", () => {
    expect(() => parseAccount("0x01", { exists: true, balance: "1e15", nonce: 0 })).toThrow(NodeApiError);
    expect(() => parseAccount("0x01", { exists: true, balance: 1000, nonce: 0 })).toThrow(NodeApiError);
    expect(() => parseAccount("0x01", { exists: true, balance: "01", nonce: 0 })).toThrow(NodeApiError);
    expect(() => parseAccount("0x01", { exists: true, balance: "5", nonce: -1 })).toThrow(NodeApiError);
  });

  it("read each status, and only the places a submission can go", () => {
    expect(parseStatus({ tip: { hash, height: 1 }, status: "pool", price_below_base: true })).toEqual({
      kind: "pool",
      priceBelowBase: true,
    });
    expect(parseStatus({ status: "unknown" })).toEqual({ kind: "unknown" });
    expect(parseStatus({ status: "included", block_hash: hash, height: 1230, position: 3, depth: 5 })).toEqual({
      kind: "included",
      blockHash: hash,
      height: 1230,
      position: 3,
      depth: 5,
    });
    expect(() => parseStatus({ status: "teleported" })).toThrow(NodeApiError);
    expect(parseSubmit({ hash, status: "waiting" })).toEqual({ kind: "accepted", hash, where: "waiting" });
    expect(() => parseSubmit({ hash, status: "refused" })).toThrow(NodeApiError);
  });
});

describe("NodeApi", () => {
  it("posts to the endpoint, with params by name and none where a method takes none", async () => {
    const { batches, urls, fetchImpl } = nodeFetch((method) =>
      method === "spq_getTip"
        ? { result: { hash, height: 1, timestamp: 2, next_base_price: "1" } }
        : { result: { hash, status: "pool" } },
    );
    const api = new NodeApi(endpoint, fetchImpl);
    await api.tip();
    await api.submit("0xabcd");
    expect(urls).toEqual([endpoint, endpoint]);
    expect(batches[0]?.[0]).not.toHaveProperty("params");
    expect(batches[1]?.[0]).toMatchObject({ method: "spq_submitTransaction", params: { transaction: "0xabcd" } });
  });

  it("reads every account of a list in one batch", async () => {
    const { batches, fetchImpl } = nodeFetch((_method, params) =>
      params?.address === "0x02"
        ? { error: { code: -32602, message: "not an address" } }
        : { result: { exists: true, balance: "10", nonce: 1, pool_tx: null } },
    );
    const accounts = await new NodeApi(endpoint, fetchImpl).accounts(["0x01", "0x02"]);
    expect(batches).toHaveLength(1);
    expect(batches[0]?.map((call) => call.params)).toEqual([{ address: "0x01" }, { address: "0x02" }]);
    expect(accounts.get("0x01")).toEqual({
      address: "0x01",
      exists: true,
      balance: "10",
      nonce: 1,
      poolTx: undefined,
      tipHeight: undefined,
    });
    const failed = accounts.get("0x02");
    expect(failed).toBeInstanceOf(NodeApiError);
    expect((failed as NodeApiError).code).toBe(-32602);
  });

  it("takes a refusal as an answer, with its name and fields", async () => {
    const expired = nodeFetch(() => ({
      error: { code: 4, message: "NONCE_EXPIRED", data: { expected_nonce: 7 } },
    }));
    expect(await new NodeApi(endpoint, expired.fetchImpl).submit("0x00")).toEqual({
      kind: "refused",
      reason: "the account already used this nonce: its next is 7 (NONCE_EXPIRED)",
      code: "NONCE_EXPIRED",
      expectedNonce: 7,
    });
    const margin = nodeFetch(() => ({
      error: { code: 9, message: "MARGIN_NOT_MET", data: { pool_tx: hash } },
    }));
    expect(await new NodeApi(endpoint, margin.fetchImpl).submit("0x00")).toEqual({
      kind: "refused",
      reason: "the account already has a transaction in the pool, and this one does not outbid it (MARGIN_NOT_MET)",
      code: "MARGIN_NOT_MET",
      poolTx: hash,
    });
    const unknownCode = nodeFetch(() => ({ error: { code: 77, message: "something new" } }));
    expect(await new NodeApi(endpoint, unknownCode.fetchImpl).submit("0x00")).toEqual({
      kind: "refused",
      reason: "something new",
      code: undefined,
    });
  });

  it("reads the node's own answers: a refusal's detail in data, and a params error's", async () => {
    // As spq-devnet answered them (feat/node-api at 8724182).
    const malformed = nodeFetch(() => ({
      error: { code: 1, message: "MALFORMED_TRANSACTION", data: { reason: "input ended: needed 32 bytes, 1 left" } },
    }));
    expect(await new NodeApi(endpoint, malformed.fetchImpl).submit("0x00")).toEqual({
      kind: "refused",
      reason: "the transaction does not decode: input ended: needed 32 bytes, 1 left (MALFORMED_TRANSACTION)",
      code: "MALFORMED_TRANSACTION",
    });
    const ahead = nodeFetch(() => ({ error: { code: 5, message: "NONCE_AHEAD", data: { expected_nonce: 3 } } }));
    expect(await new NodeApi(endpoint, ahead.fetchImpl).submit("0x00")).toEqual({
      kind: "refused",
      reason:
        "the nonce is ahead of the account's 3: an account has one transaction in flight at a time (NONCE_AHEAD)",
      code: "NONCE_AHEAD",
      expectedNonce: 3,
    });
    const badParams = nodeFetch(() => ({
      error: {
        code: -32602,
        message: "Invalid params",
        data: "character 0 after 0x is not a lowercase hex digit at line 1 column 80",
      },
    }));
    await expect(new NodeApi(endpoint, badParams.fetchImpl).account("0xEB")).rejects.toThrow(
      "Invalid params: character 0 after 0x is not a lowercase hex digit at line 1 column 80",
    );
  });

  it("maps a malformed result to that address alone", async () => {
    const { fetchImpl } = nodeFetch((_method, params) =>
      params?.address === "0x02"
        ? { result: { exists: true, balance: "1e15", nonce: 0 } }
        : { result: { exists: true, balance: "10", nonce: 1, pool_tx: null } },
    );
    const accounts = await new NodeApi(endpoint, fetchImpl).accounts(["0x01", "0x02", "0x03"]);
    expect((accounts.get("0x01") as { balance: string }).balance).toBe("10");
    expect(accounts.get("0x02")).toBeInstanceOf(NodeApiError);
    expect((accounts.get("0x02") as NodeApiError).message).toBe("the node's balance is not a decimal amount");
    expect((accounts.get("0x03") as { balance: string }).balance).toBe("10");
  });

  it("leaves out a status whose read failed or whose result is malformed", async () => {
    const other = "0x" + "cd".repeat(32);
    const third = "0x" + "ef".repeat(32);
    const { fetchImpl } = nodeFetch((_method, params) =>
      params?.hash === hash
        ? { error: { code: -32603, message: "busy" } }
        : params?.hash === other
          ? { result: { status: "included", height: "not a number" } }
          : { result: { status: "pool", price_below_base: false } },
    );
    const statuses = await new NodeApi(endpoint, fetchImpl).statuses([hash, other, third]);
    expect([...statuses.keys()]).toEqual([third]);
    expect(statuses.get(third)).toEqual({ kind: "pool", priceBelowBase: false });
  });

  it("splits a long list into batches of at most 50 calls, keeping the order", async () => {
    const { batches, fetchImpl } = nodeFetch((_method, params) => ({
      result: { exists: true, balance: String(params?.address).slice(2), nonce: 0, pool_tx: null },
    }));
    const addresses = Array.from({ length: 120 }, (_, index) => `0x${index + 1}`);
    const accounts = await new NodeApi(endpoint, fetchImpl).accounts(addresses);
    expect(batches.map((batch) => batch.length)).toEqual([50, 50, 20]);
    expect([...accounts.values()].map((account) => (account as { balance: string }).balance)).toEqual(
      addresses.map((address) => address.slice(2)),
    );
  });

  it("throws the node's error for a single call", async () => {
    const { fetchImpl } = nodeFetch(() => ({ error: { code: -32601, message: "Method not found" } }));
    await expect(new NodeApi(endpoint, fetchImpl).tip()).rejects.toThrow("Method not found");
  });

  it("says when the endpoint refuses this network", async () => {
    const forbidden = (async () => new Response("Forbidden", { status: 403 })) as typeof fetch;
    await expect(new NodeApi(endpoint, forbidden).tip()).rejects.toThrow(
      "the node's endpoint refused this request (403): it may answer only some networks",
    );
  });

  it("maps an error with no id to every call of the batch", async () => {
    const fetchImpl = (async () =>
      new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }), {
        status: 200,
      })) as typeof fetch;
    const api = new NodeApi(endpoint, fetchImpl);
    await expect(api.tip()).rejects.toThrow("Parse error");
    const statuses = await api.statuses([hash]);
    expect(statuses.size).toBe(0);
  });
  it("gives up on a node that does not answer in time", async () => {
    const hanging = ((_url: string | URL | Request, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal?.reason));
      })) as typeof fetch;
    const api = new NodeApi(endpoint, hanging, 20);
    const failure = await api.tip().catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(NodeApiError);
    expect((failure as NodeApiError).code).toBe(TIMED_OUT);
    expect((failure as NodeApiError).message).toBe("the node did not answer within 0.02 s");
  });
});

describe("NodeApi.submitSigned", () => {
  const raw = "0xabcd";

  it("passes an acceptance and a refusal through", async () => {
    const accepted = nodeFetch(() => ({ result: { hash, status: "pool" } }));
    expect(await new NodeApi(endpoint, accepted.fetchImpl).submitSigned(raw, hash)).toEqual({
      kind: "accepted",
      hash,
      where: "pool",
    });
    const refused = nodeFetch(() => ({ error: { code: 7, message: "BALANCE_NOT_COVERED" } }));
    expect(await new NodeApi(endpoint, refused.fetchImpl).submitSigned(raw, hash)).toEqual({
      kind: "refused",
      reason: "the balance does not cover the most this transaction can cost (BALANCE_NOT_COVERED)",
      code: "BALANCE_NOT_COVERED",
    });
  });

  it("takes a lost answer as unconfirmed, since the node may hold the transaction", async () => {
    const lost = (async () => {
      throw new TypeError("Failed to fetch");
    }) as typeof fetch;
    expect(await new NodeApi(endpoint, lost).submitSigned(raw, hash)).toEqual({
      kind: "unconfirmed",
      hash,
      reason: "Failed to fetch",
    });
    const hanging = ((_url: string | URL | Request, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal?.reason));
      })) as typeof fetch;
    expect(await new NodeApi(endpoint, hanging, 20).submitSigned(raw, hash)).toEqual({
      kind: "unconfirmed",
      hash,
      reason: "the node did not answer within 0.02 s",
    });
  });

  it("throws when the network refused the request before any node saw it", async () => {
    const forbidden = (async () => new Response("Forbidden", { status: 403 })) as typeof fetch;
    const failure = await new NodeApi(endpoint, forbidden).submitSigned(raw, hash).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(NodeApiError);
    expect((failure as NodeApiError).code).toBe(EDGE_REFUSED);
  });
  it("takes an answer that names no request as unconfirmed, not as a refusal", async () => {
    const noId = (async () =>
      new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32603, message: "upstream timed out" } }), {
        status: 200,
      })) as typeof fetch;
    expect(await new NodeApi(endpoint, noId).submitSigned(raw, hash)).toEqual({
      kind: "unconfirmed",
      hash,
      reason: "upstream timed out",
    });
    const otherId = (async () =>
      new Response(JSON.stringify([{ jsonrpc: "2.0", id: 999, result: { hash, status: "pool" } }]), {
        status: 200,
      })) as typeof fetch;
    expect(await new NodeApi(endpoint, otherId).submitSigned(raw, hash)).toEqual({
      kind: "unconfirmed",
      hash,
      reason: "no answer to spq_submitTransaction",
    });
  });
});

describe("NodeApi.account", () => {
  it("reads one account, and throws the node's error for it", async () => {
    const { fetchImpl } = nodeFetch((_method, params) =>
      params?.address === "0x02"
        ? { error: { code: -32602, message: "not an address" } }
        : { result: { exists: true, balance: "10", nonce: 1, pool_tx: null } },
    );
    const api = new NodeApi(endpoint, fetchImpl);
    expect(await api.account("0x01")).toEqual({
      address: "0x01",
      exists: true,
      balance: "10",
      nonce: 1,
      poolTx: undefined,
      tipHeight: undefined,
    });
    const failure = await api.account("0x02").catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(NodeApiError);
    expect((failure as NodeApiError).message).toBe("not an address");
  });
});

/** Block 5 of a local devnet as spq-devnet answered it with bodies, cut to the faucet's mint. */
const BLOCK_5 = {
  hash: "0x051f150daaef33f1f63785cbc559875eb14de7e6764ddbe43d8c6189754fd87a",
  height: 5,
  parent_hash: "0x9bf3702ecbd064dc122122c12613a8dcdba446fcb6f419fa488d1788de83c18e",
  timestamp: 1796311308,
  gas: 391336,
  base_price: "1",
  reward_address: "0x0000000000000000000000000000000000000000000000000000000000000001",
  tx_list_commitment: "0x904fc3dc26cf0da38da777819083289af6718c272aa3960e0f942f01819274c7",
  tx_hashes: ["0x3d742f43a4336479ad0aec66a7b4b88ca7f425e92f7f0f64ed13cdc957751430"],
  transactions: [
    {
      hash: "0x3d742f43a4336479ad0aec66a7b4b88ca7f425e92f7f0f64ed13cdc957751430",
      sender: "0x1a4eafcf6e443b78b953e13bab5146287aab9320f9cb070975f867b705a7315c",
      nonce: 0,
      price: "2",
      priority: "1",
      transfers: [{ recipient: "0xeb7be699b8bf72ca295110c303c268d4205ed27f4e60457f4e82930bd4bcf17c", amount: "1000000000" }],
      definition: null,
    },
  ],
};

describe("NodeApi.blocks", () => {
  it("reads a block with its bodies, as the node answers it", () => {
    expect(parseBlock(BLOCK_5)).toEqual({
      hash: BLOCK_5.hash,
      height: 5,
      parentHash: BLOCK_5.parent_hash,
      timestamp: 1796311308,
      gas: 391336,
      basePrice: "1",
      rewardAddress: BLOCK_5.reward_address,
      txHashes: BLOCK_5.tx_hashes,
      transactions: [
        {
          hash: BLOCK_5.tx_hashes[0],
          sender: "0x1a4eafcf6e443b78b953e13bab5146287aab9320f9cb070975f867b705a7315c",
          nonce: 0,
          price: "2",
          priority: "1",
          transfers: [{ recipient: "0xeb7be699b8bf72ca295110c303c268d4205ed27f4e60457f4e82930bd4bcf17c", amount: "1000000000" }],
        },
      ],
    });
    // Without bodies, and with bodies the node does not hold.
    expect(parseBlock({ ...BLOCK_5, transactions: undefined }).transactions).toBeUndefined();
    expect(parseBlock({ ...BLOCK_5, transactions: null }).transactions).toBeUndefined();
    expect(() => parseBlock({ ...BLOCK_5, tx_hashes: "0x01" })).toThrow("the node's transaction hashes are not a list");
  });

  it("asks for each height by name in one batch, and tells a missing block from a failed read", async () => {
    const { batches, fetchImpl } = nodeFetch((_method, params) => {
      switch (params?.block_id) {
        case 5:
          return { result: BLOCK_5 };
        case 6:
          return { result: null };
        case 7:
          return { error: { code: -32603, message: "NODE_STOPPED" } };
        default:
          // An answer for another height than the one asked.
          return { result: BLOCK_5 };
      }
    });
    const reads = await new NodeApi(endpoint, fetchImpl).blocks([5, 6, 7, 8], true);
    expect(batches).toHaveLength(1);
    expect(batches[0]?.map((call) => call.params)).toEqual([
      { block_id: 5, bodies: true },
      { block_id: 6, bodies: true },
      { block_id: 7, bodies: true },
      { block_id: 8, bodies: true },
    ]);
    expect([...reads.blocks.keys()]).toEqual([5]);
    expect(reads.blocks.get(5)?.hash).toBe(BLOCK_5.hash);
    // A null answer is a block the node does not have; an error or another height is a failed read.
    expect(reads.missing).toEqual([6]);
    expect(reads.failed).toEqual([7, 8]);
    expect(reads.problem).toBe("block 7: NODE_STOPPED");
  });
});
