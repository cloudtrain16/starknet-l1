/**
 * The node API as the wallet calls it: JSON-RPC 2.0 at `POST /v0`, straight from the browser,
 * with params by name. These are the phase 1 methods of the RPC API part of the implementation
 * design, whose "Phase 1 shapes" and "Errors" sections this file follows: it is the only place
 * that knows the wire format. Fields are snake_case on the wire; the parsers also take
 * camelCase.
 */

/** The node API's URL: dev-01's endpoint in a deployment, a local devnet's by default. */
export const NODE_API_URL = process.env.NEXT_PUBLIC_SPQ_RPC_URL ?? "http://127.0.0.1:9545/v0";

/** The transaction format this wallet signs: today's transfer (`ledger_core::transaction`). */
export const WALLET_TX_FORMAT = "transfer";

/** The most calls the node takes in one batch (the part's "Limits"); longer lists go in several. */
export const MAX_BATCH_CALLS = 50;

/** What the network is, from spq_getNetwork. */
export interface NetworkInfo {
  apiVersion: string | undefined;
  /** The network id every transaction names. */
  networkId: number;
  /** The genesis block's hash: a devnet that starts over has a new one. */
  genesisHash: string | undefined;
  /** The signature scheme of the network's accounts, as its standard names it. */
  scheme: string;
  /** The transaction format the node accepts; `transfer` today. */
  txFormat: string | undefined;
  /** The block interval the network targets, in seconds. */
  blockIntervalSecs: number | undefined;
  /** How far ahead of a node's clock a block's timestamp may run, in seconds. */
  maxFutureTimestampSecs: number | undefined;
  /** How many accounts the devnet funds at genesis; `undefined` off a devnet. */
  fundedAccounts: number | undefined;
  /** The commit the node was built from, when the build recorded one. */
  nodeCommit: string | undefined;
}

/** The chain's tip, from spq_getTip. */
export interface Tip {
  hash: string;
  height: number;
  /** The tip's block timestamp, in seconds since the Unix epoch. */
  timestamp: number;
  /** The next block's base price per unit of gas, a decimal string. */
  nextBasePrice: string;
}

/** An account at the tip, from spq_getAccount. */
export interface AccountState {
  address: string;
  /** Whether the account has a record. One without a record has balance 0 and nonce 0. */
  exists: boolean;
  /** The balance in base units, a decimal string. */
  balance: string;
  /** The nonce its next transaction must carry. */
  nonce: number;
  /** The hash of its transaction in the pool; `undefined` when it has none. */
  poolTx: string | undefined;
  /** The height of the tip the node read. */
  tipHeight: number | undefined;
  /** The hash of the tip the node read. */
  tipHash: string | undefined;
}

/** One transfer of a transaction in a block. */
export interface BlockTransfer {
  recipient: string;
  /** In base units, a decimal string. */
  amount: string;
}

/** A transaction's body as spq_getBlock decodes it: no authorization. */
export interface BlockTx {
  hash: string;
  sender: string;
  nonce: number;
  /** The most it pays per unit of gas, a decimal string. */
  price: string;
  /** The most of that which goes to the producer, a decimal string. */
  priority: string;
  transfers: BlockTransfer[];
}

/** What a read of several blocks found. */
export interface BlockReads {
  /** The blocks read, by height. */
  blocks: Map<number, BlockInfo>;
  /** The heights the node has no block at: its answer was `null`. */
  missing: number[];
  /** The heights whose read failed, or whose answer is malformed or names another height. */
  failed: number[];
  /** The first failure, for a message; `undefined` when none failed. */
  problem: string | undefined;
}

/** A block, from spq_getBlock. */
export interface BlockInfo {
  hash: string;
  height: number;
  parentHash: string;
  /** In seconds since the Unix epoch. */
  timestamp: number;
  /** The gas its transactions used. */
  gas: number;
  /** The base price per unit of gas in this block, a decimal string. */
  basePrice: string;
  /** Where the block's reward went: its producer's address. */
  rewardAddress: string;
  /** Its transactions' hashes, in block order. */
  txHashes: string[];
  /** Its transactions' bodies, in block order; `undefined` when they were not asked for or the node does not hold them all. */
  transactions: BlockTx[] | undefined;
}

/** The names of the node's refusals, by JSON-RPC error code (the part's "Errors" table). */
export const REFUSAL_NAMES: Readonly<Record<number, string>> = {
  1: "MALFORMED_TRANSACTION",
  2: "INVALID_SIGNATURE",
  3: "NEVER_INCLUDABLE",
  4: "NONCE_EXPIRED",
  5: "NONCE_AHEAD",
  6: "GAS_ABOVE_MAX",
  7: "BALANCE_NOT_COVERED",
  8: "POOL_FULL",
  9: "MARGIN_NOT_MET",
  10: "WAITING_FULL",
  20: "TIP_MOVED",
};

/**
 * Where a submitted transaction went, from spq_submitTransaction; a refusal is its error.
 * `unconfirmed` is the wallet's own: the request failed in transport (no answer, a timeout, a
 * page that is not JSON), so the node may or may not hold the transaction, and the wallet asks
 * for its status as for an accepted one.
 */
export type SubmitOutcome =
  | { kind: "accepted"; hash: string; where: "pool" | "waiting" | "included" }
  | { kind: "unconfirmed"; hash: string; reason: string }
  | {
      kind: "refused";
      reason: string;
      /** The refusal's name, such as NONCE_AHEAD; `undefined` for a code the wallet does not know. */
      code: string | undefined;
      /** The nonce the account is at, for NONCE_EXPIRED and NONCE_AHEAD. */
      expectedNonce?: number;
      /** The account's transaction in the pool, for MARGIN_NOT_MET. */
      poolTx?: string;
    };

/** A transaction's status, from spq_getTransactionStatus. */
export type TxStatus =
  | { kind: "unknown" }
  | { kind: "pool"; priceBelowBase: boolean }
  | { kind: "waiting" }
  | { kind: "included"; blockHash: string; height: number; position: number; depth: number };

/** The code of the error for a request the network refused before any node saw it (HTTP 403). */
export const EDGE_REFUSED = 403;
/** The code of the error for a request the node did not answer in time. */
export const TIMED_OUT = 408;
/** How long the wallet waits for the node to answer one request, in milliseconds. */
export const REQUEST_TIMEOUT_MS = 15_000;

/** A JSON-RPC error the node answered with, or a request that got no answer. */
export class NodeApiError extends Error {
  constructor(
    readonly code: number,
    message: string,
    readonly data: unknown,
  ) {
    super(message);
    this.name = "NodeApiError";
  }
}

interface Call {
  method: string;
  /** Params by name; `undefined` for a method that takes none. */
  params: Record<string, unknown> | undefined;
}

/**
 * One request's outcome. An error is `answered` when the node answered this request's id with
 * it; otherwise nothing answered the request itself (no item with its id, or an error with no
 * id), and the node may still have acted on it.
 */
type Outcome = { result: unknown } | { error: NodeApiError; answered: boolean };

/** The node API at `endpoint`. */
export class NodeApi {
  private nextId = 1;

  constructor(
    private readonly endpoint: string = NODE_API_URL,
    private readonly fetchImpl: typeof fetch = (input, init) => fetch(input, init),
    /** How long to wait for one answer, in milliseconds. */
    private readonly timeoutMs: number = REQUEST_TIMEOUT_MS,
  ) {}

  async network(): Promise<NetworkInfo> {
    return parseNetwork(await this.call("spq_getNetwork", undefined));
  }

  async tip(): Promise<Tip> {
    return parseTip(await this.call("spq_getTip", undefined));
  }

  /** The account at `address`. Throws a `NodeApiError` when the read fails. */
  async account(address: string): Promise<AccountState> {
    const state = (await this.accounts([address])).get(address);
    if (state === undefined) {
      throw new NodeApiError(-32603, "the node answered no result", undefined);
    }
    if (state instanceof NodeApiError) {
      throw state;
    }
    return state;
  }

  /**
   * Every address's account, read in batches of at most `MAX_BATCH_CALLS`. A failed read maps to
   * its error.
   */
  async accounts(addresses: string[]): Promise<Map<string, AccountState | NodeApiError>> {
    const outcomes = await this.batch(
      addresses.map((address) => ({ method: "spq_getAccount", params: { address } })),
    );
    const accounts = new Map<string, AccountState | NodeApiError>();
    addresses.forEach((address, index) => {
      const outcome = outcomes[index];
      if (outcome === undefined) {
        accounts.set(address, new NodeApiError(-32603, "the node answered no result", undefined));
      } else if ("error" in outcome) {
        accounts.set(address, outcome.error);
      } else {
        // A malformed result is that address's error, not the whole read's.
        try {
          accounts.set(address, parseAccount(address, outcome.result));
        } catch (error) {
          accounts.set(address, asNodeApiError(error));
        }
      }
    });
    return accounts;
  }

  /**
   * Submits the signed transaction `raw` (0x hex), whose hash is `hash`, and says what became of
   * it. A refusal is an answer. So is a failure after the request may have reached the node:
   * `unconfirmed`, since the node may hold the transaction and the wallet asks for its status.
   * A request the network refused before any node saw it (`EDGE_REFUSED`) throws: nothing was
   * sent.
   */
  async submitSigned(raw: string, hash: string): Promise<SubmitOutcome> {
    try {
      return await this.submit(raw);
    } catch (error) {
      if (error instanceof NodeApiError && error.code === EDGE_REFUSED) {
        throw error;
      }
      return { kind: "unconfirmed", hash, reason: error instanceof Error ? error.message : String(error) };
    }
  }

  /** Submits the canonical encoding `raw` (0x hex). A refusal is an answer, not an exception. */
  async submit(raw: string): Promise<SubmitOutcome> {
    const [outcome] = await this.batch([{ method: "spq_submitTransaction", params: { transaction: raw } }]);
    if (outcome === undefined) {
      throw new NodeApiError(-32603, "the node answered no result", undefined);
    }
    if ("error" in outcome) {
      // Only an error the node gave this request is a refusal. An answer to nothing in
      // particular (a gateway's error body, an error with no id) says nothing about the
      // transaction, so it throws, and `submitSigned` takes it as unconfirmed.
      if (!outcome.answered) {
        throw outcome.error;
      }
      return refusal(outcome.error);
    }
    return parseSubmit(outcome.result);
  }

  /**
   * The blocks at `heights` on the node's current chain, with their transactions' bodies when
   * `bodies` is set, read in batches of at most `MAX_BATCH_CALLS`: the blocks read, the heights
   * the node answered it has no block at (`null`), and the heights whose read failed or whose
   * answer is malformed or names another height, with the first such problem.
   */
  async blocks(heights: number[], bodies: boolean): Promise<BlockReads> {
    const outcomes = await this.batch(
      heights.map((height) => ({ method: "spq_getBlock", params: { block_id: height, bodies } })),
    );
    const reads: BlockReads = { blocks: new Map(), missing: [], failed: [], problem: undefined };
    const fail = (height: number, problem: string) => {
      reads.failed.push(height);
      reads.problem ??= `block ${height}: ${problem}`;
    };
    heights.forEach((height, index) => {
      const outcome = outcomes[index];
      if (outcome === undefined) return fail(height, "no answer");
      if ("error" in outcome) return fail(height, outcome.error.message);
      if (outcome.result === null) {
        reads.missing.push(height);
        return;
      }
      try {
        const block = parseBlock(outcome.result);
        if (block.height !== height) return fail(height, `the node answered block ${block.height}`);
        reads.blocks.set(height, block);
      } catch (error) {
        fail(height, error instanceof Error ? error.message : String(error));
      }
    });
    return reads;
  }

  /**
   * Every hash's status, read in batches of at most `MAX_BATCH_CALLS`. A hash whose read failed, or whose result is
   * malformed, is left out: the wallet keeps the status it had, since a failed read says nothing
   * about the transaction.
   */
  async statuses(hashes: string[]): Promise<Map<string, TxStatus>> {
    const outcomes = await this.batch(
      hashes.map((hash) => ({ method: "spq_getTransactionStatus", params: { hash } })),
    );
    const statuses = new Map<string, TxStatus>();
    hashes.forEach((hash, index) => {
      const outcome = outcomes[index];
      if (outcome === undefined || "error" in outcome) {
        return;
      }
      try {
        statuses.set(hash, parseStatus(outcome.result));
      } catch {
        // Left out, as a failed read is.
      }
    });
    return statuses;
  }

  private async call(method: string, params: Record<string, unknown> | undefined): Promise<unknown> {
    const [outcome] = await this.batch([{ method, params }]);
    if (outcome === undefined) {
      throw new NodeApiError(-32603, "the node answered no result", undefined);
    }
    if ("error" in outcome) {
      throw outcome.error;
    }
    return outcome.result;
  }

  /** Sends `calls` in batches of at most `MAX_BATCH_CALLS`, and returns their outcomes in order. */
  private async batch(calls: Call[]): Promise<Outcome[]> {
    const outcomes: Outcome[] = [];
    for (let start = 0; start < calls.length; start += MAX_BATCH_CALLS) {
      outcomes.push(...(await this.oneBatch(calls.slice(start, start + MAX_BATCH_CALLS))));
    }
    return outcomes;
  }

  /** Sends `calls` as one JSON-RPC batch and returns their outcomes in the same order. */
  private async oneBatch(calls: Call[]): Promise<Outcome[]> {
    if (calls.length === 0) {
      return [];
    }
    const requests = calls.map((call) => ({
      jsonrpc: "2.0",
      id: this.nextId++,
      method: call.method,
      ...(call.params === undefined ? {} : { params: call.params }),
    }));
    // A request with no deadline could hang the poll, which runs one at a time, for good.
    const signal = AbortSignal.timeout(this.timeoutMs);
    let answer: unknown;
    try {
      const response = await this.fetchImpl(this.endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(requests),
        signal,
      });
      if (response.status === 403) {
        throw new NodeApiError(
          EDGE_REFUSED,
          "the node's endpoint refused this request (403): it may answer only some networks",
          undefined,
        );
      }
      answer = await response.json();
    } catch (error) {
      if (signal.aborted) {
        throw new NodeApiError(TIMED_OUT, `the node did not answer within ${this.timeoutMs / 1_000} s`, undefined);
      }
      throw error;
    }
    const answers = Array.isArray(answer) ? answer : [answer];
    const byId = new Map<unknown, Record<string, unknown>>();
    let unmatched: NodeApiError | undefined;
    for (const item of answers) {
      if (typeof item !== "object" || item === null) {
        continue;
      }
      const record = item as Record<string, unknown>;
      if (record.id === null || record.id === undefined) {
        unmatched = toError(record.error);
      } else {
        byId.set(record.id, record);
      }
    }
    return requests.map((request): Outcome => {
      const record = byId.get(request.id);
      if (record === undefined) {
        return {
          error: unmatched ?? new NodeApiError(-32603, `no answer to ${request.method}`, undefined),
          answered: false,
        };
      }
      if ("error" in record && record.error !== undefined && record.error !== null) {
        return { error: toError(record.error), answered: true };
      }
      return { result: record.result };
    });
  }
}

function asNodeApiError(error: unknown): NodeApiError {
  return error instanceof NodeApiError
    ? error
    : new NodeApiError(-32603, error instanceof Error ? error.message : String(error), undefined);
}

function toError(value: unknown): NodeApiError {
  const error = (typeof value === "object" && value !== null ? value : {}) as Record<string, unknown>;
  const code = typeof error.code === "number" ? error.code : -32603;
  const name = typeof error.message === "string" ? error.message : "the node answered an error";
  // JSON-RPC's own errors carry their detail as a string in `data` ("Invalid params" names the
  // parameter and why), so it goes in the message a person reads.
  const message = typeof error.data === "string" && error.data !== "" ? `${name}: ${error.data}` : name;
  return new NodeApiError(code, message, error.data);
}

/** A submission's error as a refusal, with the fields the part's "Errors" table names. */
function refusal(error: NodeApiError): SubmitOutcome {
  const data = (typeof error.data === "object" && error.data !== null ? error.data : {}) as Record<string, unknown>;
  const code = REFUSAL_NAMES[error.code];
  const outcome: SubmitOutcome = { kind: "refused", reason: refusalText(code, error.message, data), code };
  const expectedNonce = field(data, "expectedNonce");
  if (typeof expectedNonce === "number") {
    outcome.expectedNonce = expectedNonce;
  }
  const poolTx = field(data, "poolTx");
  if (typeof poolTx === "string") {
    outcome.poolTx = poolTx;
  }
  return outcome;
}

/**
 * What the refusal named `code` means, for a person: the node's message is only the name, and
 * its detail is in `data`. A code the wallet does not know keeps the node's `message`.
 */
function refusalText(code: string | undefined, message: string, data: Record<string, unknown>): string {
  const expectedNonce = field(data, "expectedNonce");
  const nonceText = typeof expectedNonce === "number" ? ` ${expectedNonce}` : "";
  switch (code) {
    case "MALFORMED_TRANSACTION": {
      const reason = field(data, "reason");
      return `the transaction does not decode${typeof reason === "string" ? `: ${reason}` : ""} (${code})`;
    }
    case "INVALID_SIGNATURE":
      return `the signature does not verify for this account (${code})`;
    case "NEVER_INCLUDABLE":
      return `no block can ever include this transaction (${code})`;
    case "NONCE_EXPIRED":
      return `the account already used this nonce: its next is${nonceText} (${code})`;
    case "NONCE_AHEAD":
      return `the nonce is ahead of the account's${nonceText}: an account has one transaction in flight at a time (${code})`;
    case "GAS_ABOVE_MAX":
      return `the transaction uses more gas than one transaction may (${code})`;
    case "BALANCE_NOT_COVERED":
      return `the balance does not cover the most this transaction can cost (${code})`;
    case "POOL_FULL":
      return `the node's pool is full and this transaction pays too little to enter it (${code})`;
    case "MARGIN_NOT_MET":
      return `the account already has a transaction in the pool, and this one does not outbid it (${code})`;
    case "WAITING_FULL":
      return `the node has no room to keep this transaction until it can enter the pool (${code})`;
    default:
      return message;
  }
}

/** The field named `camelName`, or its snake_case spelling. */
function field(record: Record<string, unknown>, camelName: string): unknown {
  if (camelName in record) {
    return record[camelName];
  }
  const snakeName = camelName.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
  return record[snakeName];
}

function asRecord(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new NodeApiError(-32603, `the node's ${what} is not an object`, value);
  }
  return value as Record<string, unknown>;
}

function asNumber(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new NodeApiError(-32603, `the node's ${what} is not a whole number`, value);
  }
  return value;
}

function asDecimal(value: unknown, what: string): string {
  if (typeof value !== "string" || !/^(0|[1-9]\d*)$/.test(value)) {
    throw new NodeApiError(-32603, `the node's ${what} is not a decimal amount`, value);
  }
  return value;
}

function asHex(value: unknown, what: string): string {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]*$/.test(value)) {
    throw new NodeApiError(-32603, `the node's ${what} is not 0x hex`, value);
  }
  return value.toLowerCase();
}

function optionalNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) ? value : undefined;
}

function optionalString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

export function parseNetwork(value: unknown): NetworkInfo {
  const record = asRecord(value, "network");
  const genesisHash = field(record, "genesisHash");
  return {
    apiVersion: optionalString(field(record, "apiVersion")),
    networkId: asNumber(field(record, "networkId"), "network id"),
    genesisHash: genesisHash === undefined || genesisHash === null ? undefined : asHex(genesisHash, "genesis hash"),
    scheme: optionalString(field(record, "scheme")) ?? "",
    txFormat: optionalString(field(record, "txFormat")),
    blockIntervalSecs: optionalNumber(field(record, "blockIntervalSecs")),
    maxFutureTimestampSecs: optionalNumber(field(record, "maxFutureTimestampSecs")),
    fundedAccounts: optionalNumber(field(record, "fundedAccounts")),
    nodeCommit: optionalString(field(record, "nodeCommit")),
  };
}

export function parseTip(value: unknown): Tip {
  const record = asRecord(value, "tip");
  return {
    hash: asHex(field(record, "hash"), "tip hash"),
    height: asNumber(field(record, "height"), "tip height"),
    timestamp: asNumber(field(record, "timestamp"), "tip timestamp"),
    nextBasePrice: asDecimal(field(record, "nextBasePrice"), "base price"),
  };
}

export function parseAccount(address: string, value: unknown): AccountState {
  const record = asRecord(value, "account");
  const tip = field(record, "tip");
  const poolTx = field(record, "poolTx");
  return {
    address,
    exists: field(record, "exists") === true,
    balance: asDecimal(field(record, "balance"), "balance"),
    nonce: asNumber(field(record, "nonce"), "nonce"),
    poolTx: poolTx === undefined || poolTx === null ? undefined : asHex(poolTx, "pool transaction"),
    tipHeight:
      typeof tip === "object" && tip !== null ? optionalNumber((tip as Record<string, unknown>).height) : undefined,
    tipHash:
      typeof tip === "object" && tip !== null && typeof (tip as Record<string, unknown>).hash === "string"
        ? asHex((tip as Record<string, unknown>).hash, "tip hash")
        : undefined,
  };
}

export function parseSubmit(value: unknown): SubmitOutcome {
  const record = asRecord(value, "submit answer");
  const where = String(field(record, "status") ?? "");
  if (where !== "pool" && where !== "waiting" && where !== "included") {
    throw new NodeApiError(-32603, `the node put the transaction in an unknown place: ${where}`, value);
  }
  return { kind: "accepted", hash: asHex(field(record, "hash"), "transaction hash"), where };
}

export function parseStatus(value: unknown): TxStatus {
  const record = asRecord(value, "status");
  const kind = String(field(record, "status") ?? "");
  switch (kind) {
    case "unknown":
    case "waiting":
      return { kind };
    case "pool":
      return { kind, priceBelowBase: field(record, "priceBelowBase") === true };
    case "included":
      return {
        kind,
        blockHash: asHex(field(record, "blockHash"), "block hash"),
        height: asNumber(field(record, "height"), "block height"),
        position: asNumber(field(record, "position"), "position"),
        depth: asNumber(field(record, "depth"), "depth"),
      };
    default:
      throw new NodeApiError(-32603, `unknown transaction status: ${kind}`, value);
  }
}

function parseTransfer(value: unknown): BlockTransfer {
  const record = asRecord(value, "transfer");
  return {
    recipient: asHex(field(record, "recipient"), "recipient"),
    amount: asDecimal(field(record, "amount"), "amount"),
  };
}

function parseBlockTx(value: unknown): BlockTx {
  const record = asRecord(value, "transaction");
  const transfers = field(record, "transfers");
  if (!Array.isArray(transfers)) {
    throw new NodeApiError(-32603, "the node's transfers are not a list", value);
  }
  return {
    hash: asHex(field(record, "hash"), "transaction hash"),
    sender: asHex(field(record, "sender"), "sender"),
    nonce: asNumber(field(record, "nonce"), "nonce"),
    price: asDecimal(field(record, "price"), "price"),
    priority: asDecimal(field(record, "priority"), "priority"),
    transfers: transfers.map(parseTransfer),
  };
}

export function parseBlock(value: unknown): BlockInfo {
  const record = asRecord(value, "block");
  const txHashes = field(record, "txHashes");
  if (!Array.isArray(txHashes)) {
    throw new NodeApiError(-32603, "the node's transaction hashes are not a list", value);
  }
  const transactions = field(record, "transactions");
  return {
    hash: asHex(field(record, "hash"), "block hash"),
    height: asNumber(field(record, "height"), "block height"),
    parentHash: asHex(field(record, "parentHash"), "parent hash"),
    timestamp: asNumber(field(record, "timestamp"), "block timestamp"),
    gas: asNumber(field(record, "gas"), "block gas"),
    basePrice: asDecimal(field(record, "basePrice"), "base price"),
    rewardAddress: asHex(field(record, "rewardAddress"), "reward address"),
    txHashes: txHashes.map((hash) => asHex(hash, "transaction hash")),
    transactions: Array.isArray(transactions) ? transactions.map(parseBlockTx) : undefined,
  };
}
