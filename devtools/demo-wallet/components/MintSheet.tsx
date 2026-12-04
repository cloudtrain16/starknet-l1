"use client";

import { useEffect, useRef, useState } from "react";

import type { ActiveAccount, KeyRef } from "@/lib/accounts";
import { describeAmountInputError, formatAmount, parseAmountInput } from "@/lib/amounts";
import { DEFAULT_MINT_AMOUNT, MAX_MINT_AMOUNT, MAX_MINT_ATTEMPTS, isFaucetBusy } from "@/lib/faucet";
import type { AccountState, NodeApi } from "@/lib/nodeApi";
import { shortAddress } from "@/lib/recipient";
import { type SentTransaction, describeSent } from "@/lib/sentLog";
import type { SignerClient } from "@/lib/signer/signerClient";
import { waitForNewTip } from "@/lib/waitForTip";

interface MintSheetProps {
  api: NodeApi;
  signer: SignerClient;
  networkId: number;
  scheme: string;
  /** The funded index of the faucet that pays the mint. */
  faucetIndex: number;
  /** The network's block interval in seconds, when the node reports it: how long to wait for a block. */
  blockIntervalSecs: number | undefined;
  /** The account that receives the mint. */
  me: ActiveAccount;
  /** Whether that account has a record yet: a first mint creates it. */
  meExists: boolean;
  onClose: () => void;
  onMinted: (sent: SentTransaction) => void;
}

type Step =
  | { kind: "form"; error: string | undefined }
  | { kind: "working"; message: string }
  | { kind: "done"; sent: SentTransaction }
  | { kind: "failed"; reason: string };

/**
 * Mint: a transfer from the devnet's faucet, a genesis-funded account whose key every wallet
 * derives, to the person's own account. The faucet pays the fee.
 */
export function MintSheet(props: MintSheetProps) {
  const faucetKey: KeyRef = { kind: "funded", network: props.networkId, scheme: props.scheme, index: props.faucetIndex };
  const [amountText, setAmountText] = useState(formatAmount(DEFAULT_MINT_AMOUNT));
  const [faucet, setFaucet] = useState<{ address: string; state: AccountState | undefined }>();
  const [step, setStep] = useState<Step>({ kind: "form", error: undefined });

  // A read that finishes after the sheet closed changes nothing.
  const open = useRef(false);

  async function loadFaucet() {
    try {
      const key = await props.signer.loadKey(faucetKey);
      const state = (await props.api.accounts([key.address])).get(key.address);
      if (open.current) setFaucet({ address: key.address, state: state instanceof Error ? undefined : state });
    } catch (error) {
      if (open.current) setStep({ kind: "failed", reason: `Cannot load the faucet: ${errorText(error)}` });
    }
  }

  useEffect(() => {
    open.current = true;
    void loadFaucet();
    return () => {
      open.current = false;
    };
    // The faucet is read when the sheet opens, and again from Try again when that read failed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function tryAgain() {
    setStep({ kind: "form", error: undefined });
    // Without the faucet, Mint stays disabled: read it again rather than leave the form dead.
    if (faucet === undefined) void loadFaucet();
  }

  async function mint() {
    const parsed = parseAmountInput(amountText);
    if ("error" in parsed) {
      setStep({ kind: "form", error: describeAmountInputError(parsed.error) });
      return;
    }
    if (BigInt(parsed.amount) > MAX_MINT_AMOUNT) {
      setStep({ kind: "form", error: `Mint at most ${formatAmount(MAX_MINT_AMOUNT)} at a time.` });
      return;
    }
    if (faucet === undefined) {
      return;
    }
    const blockMs = (props.blockIntervalSecs ?? 60) * 1_000;
    // Someone else's mint holds the faucet this block: say so, and wait for the next one.
    const waitForFaucet = async (tipHash: string, attempt: number) => {
      setStep({
        kind: "working",
        message: `The faucet is busy this block: someone else is minting. Trying again at the next block, attempt ${attempt + 1} of ${MAX_MINT_ATTEMPTS}.`,
      });
      await waitForNewTip(() => props.api.tip(), tipHash, 3 * blockMs);
    };
    setStep({ kind: "working", message: "Signing with the faucet's key…" });
    try {
      for (let attempt = 1; attempt <= MAX_MINT_ATTEMPTS; attempt++) {
        const tip = await props.api.tip();
        const faucetState = await props.api.account(faucet.address);
        // The pool already holds a faucet transaction: a mint now would be refused, so wait.
        if (faucetState.poolTx !== undefined) {
          if (attempt === MAX_MINT_ATTEMPTS) {
            setStep({ kind: "failed", reason: `The faucet stayed busy for ${MAX_MINT_ATTEMPTS} blocks. Try again later.` });
            return;
          }
          await waitForFaucet(tip.hash, attempt);
          continue;
        }
        const request = {
          nonce: faucetState.nonce,
          price: (BigInt(tip.nextBasePrice) * 2n || 1n).toString(),
          priority: "1",
          transfers: [{ recipient: props.me.address, amount: parsed.amount }],
        };
        const preview = await props.signer.previewTransfer(
          faucet.address,
          request,
          props.meExists ? 0 : 1,
          tip.nextBasePrice,
          faucetState.balance,
        );
        if (preview.balanceAfter === null) {
          setStep({ kind: "failed", reason: `The faucet holds ${formatAmount(faucetState.balance)}, not enough for this mint and its fee.` });
          return;
        }
        const signed = await props.signer.signTransfer(faucetKey, request);
        // A lost answer comes back as unconfirmed; a request no node saw throws, and the sheet
        // shows why.
        // Stamped before the request: a block can land, and the poll see it, while it is under way.
        const sentAt = Date.now();
        const answer = await props.api.submitSigned(signed.raw, signed.hash);
        if (answer.kind === "accepted" || answer.kind === "unconfirmed") {
          const sent: SentTransaction = {
            kind: "mint",
            hash: signed.hash,
            fromLabel: `Faucet (account ${props.faucetIndex})`,
            from: faucet.address,
            nonce: request.nonce,
            transfers: [{ to: props.me.address, amount: parsed.amount }],
            amount: parsed.amount,
            gas: preview.gas,
            maxFee: preview.maxFee,
            sentAt,
            signingMs: Math.round(signed.signingMs),
            answer,
            status: undefined,
          };
          props.onMinted(sent);
          setStep({ kind: "done", sent });
          return;
        }
        if (!isFaucetBusy(answer) || attempt === MAX_MINT_ATTEMPTS) {
          setStep({ kind: "failed", reason: `The node refused the mint: ${answer.reason}` });
          return;
        }
        await waitForFaucet(tip.hash, attempt);
      }
    } catch (error) {
      setStep({ kind: "failed", reason: errorText(error) });
    }
  }

  return (
    <div className="overlay" role="dialog" aria-modal="true" aria-labelledby="mint-title">
      <div className="sheet">
        <h2 id="mint-title">Mint</h2>
        <div className="step">Tokens from the devnet&apos;s faucet, to {props.me.label}</div>

        {step.kind === "form" && (
          <>
            <div className="field">
              <label htmlFor="mint-amount">Amount</label>
              <input
                id="mint-amount"
                value={amountText}
                onChange={(event) => setAmountText(event.target.value)}
                inputMode="numeric"
                autoComplete="off"
              />
              <span className="hint">In base units, at most {formatAmount(MAX_MINT_AMOUNT)} at a time.</span>
            </div>
            <dl className="facts">
              <dt>From the faucet</dt>
              <dd>
                Account {props.faucetIndex}{" "}
                <span className="mono small">{faucet === undefined ? "…" : shortAddress(faucet.address)}</span>
              </dd>
              <dt className="small">Faucet balance</dt>
              <dd className="small">{faucet?.state === undefined ? "…" : formatAmount(faucet.state.balance)}</dd>
              <dt className="small">Fee</dt>
              <dd className="small">The faucet pays it</dd>
            </dl>
            <p className="note">
              Every wallet mints from this one account, whose key anyone on the devnet can derive. It sends one
              transaction per block, so when two people mint at once, one waits a block.
            </p>
            {step.error !== undefined && <p className="error">{step.error}</p>}
            <div className="sheet-actions">
              <button className="btn" onClick={props.onClose}>
                Cancel
              </button>
              <button className="btn primary big" onClick={mint} disabled={faucet === undefined}>
                Mint
              </button>
            </div>
          </>
        )}

        {step.kind === "working" && <p className="note">{step.message}</p>}

        {step.kind === "done" && (
          <>
            {step.sent.answer.kind === "unconfirmed" ? (
              <p className="note">
                Sent {formatAmount(step.sent.amount)}, but the node&apos;s answer was lost ({step.sent.answer.reason}).
                The wallet asks for its status, and Activity shows whether it lands.
              </p>
            ) : (
              <p>
                Minted {formatAmount(step.sent.amount)}. {describeSent(step.sent)}: Activity shows when it reaches your
                balance.
              </p>
            )}
            <p className="small mono">{step.sent.hash}</p>
            <div className="sheet-actions">
              <button className="btn primary big" onClick={props.onClose}>
                Done
              </button>
            </div>
          </>
        )}

        {step.kind === "failed" && (
          <>
            <p className="error">{step.reason}</p>
            <div className="sheet-actions">
              <button className="btn" onClick={props.onClose}>
                Close
              </button>
              <button className="btn primary big" onClick={tryAgain}>
                Try again
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
