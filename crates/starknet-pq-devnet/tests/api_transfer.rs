//! The JSON-RPC API of a node that produces no blocks, as dev-01's API node is: a transfer
//! submitted over HTTP is pooled, reaches the producer, and is included; the account reads
//! follow it; every refusal comes back under its code; and the port answers the health check,
//! a browser's preflight, and nothing else.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ledger_core::Encode;
use serde_json::{Value, json};
use starknet_pq_devnet::chain_params::{BASE_PRICE, ChainParams, FUNDED_BALANCE};
use starknet_pq_devnet::devnet_producer::{DevnetConfig, DevnetProducer, NODE_COMMIT, launch, run};
use starknet_pq_p2p::hash::Address;
use starknet_pq_p2p::transaction::{
    Amount, Nonce, SignatureScheme, Transaction, Transfer, Transfers, TxBody,
};
use starknet_pq_p2p::units::NetworkId;
use starknet_pq_producer::runner::RunError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(120);

const PARAMS: ChainParams = ChainParams {
    network: NetworkId(45),
    // Tests run unoptimized but for the hash itself: a block every few hundred milliseconds.
    difficulty: 100_000,
    // The scheme the devnet runs by default.
    scheme: SignatureScheme::SlhBlake2s128s,
    num_funded_accounts: 8,
    block_interval_secs: 10,
    difficulty_period_blocks: None,
};
/// The funded account the test pays from, and the priority fee it offers per unit of gas.
const PAYER: usize = 6;
const PRIORITY: u128 = 3;
const AMOUNT: u128 = 1_234;

/// A node of the test network: a producer when `producer_id` is given, else one that relays
/// and keeps a pool. No process has a wallet, so the only transactions are the test's.
fn config(peers: Vec<SocketAddr>, producer_id: Option<u64>) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers,
        peer_names: vec![],
        params: PARAMS,
        relay_txs: true,
        producer_id,
        miner: false,
        job_refresh: Duration::from_secs(1),
        payment_interval: None,
        split_accounts: false,
        seed: 1,
        status_interval: Duration::from_secs(1),
        run_for: None,
        data_dir: None,
        metrics_listen: None,
        api_listen: None,
        wallet_accounts: None,
        verbose: false,
        proof_format: None,
        replace_proven_signatures: false,
    }
}

/// Polls `check` until it returns `Some`, failing after [`WAIT`].
async fn wait_for<T, F, Fut>(what: &str, mut check: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let started = Instant::now();
    loop {
        if let Some(found) = check().await {
            return found;
        }
        assert!(started.elapsed() < WAIT, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An HTTP answer: the status, the headers with lowercase names, and the body.
struct HttpAnswer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpAnswer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header_name, _)| header_name == name)
            .map(|(_, value)| value.as_str())
    }
}

/// One HTTP/1.1 exchange on a connection of its own: `method path`, with `body` as JSON when
/// given, and `extra_headers` as whole lines.
async fn http(
    api_addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[&str],
    body: Option<&str>,
) -> HttpAnswer {
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for header in extra_headers {
        request.push_str(header);
        request.push_str("\r\n");
    }
    if let Some(body) = body {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    request.push_str("\r\n");
    request.push_str(body.unwrap_or(""));
    let mut stream = TcpStream::connect(api_addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    // A server that refuses a long request may close before it has read all of it.
    let _ = stream.read_to_end(&mut answer).await;
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("no end of head in {answer:?}"));
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|status_line| status_line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("no status in {head:?}"));
    let headers = lines
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.to_string()))
        .collect::<Vec<_>>();
    assert!(
        !headers
            .iter()
            .any(|(name, value)| name == "transfer-encoding" && value.contains("chunked")),
        "the test's HTTP client reads no chunked body: {head}"
    );
    HttpAnswer {
        status,
        headers,
        body: body.to_string(),
    }
}

/// One JSON-RPC call: the whole response object.
async fn call(api_addr: SocketAddr, method: &str, params: Value) -> Value {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let answer = http(api_addr, "POST", "/v0", &[], Some(&request.to_string())).await;
    assert_eq!(answer.status, 200, "{method}: {}", answer.body);
    serde_json::from_str(&answer.body).unwrap_or_else(|_| panic!("not JSON: {}", answer.body))
}

/// The result of a call that must succeed.
async fn result(api_addr: SocketAddr, method: &str, params: Value) -> Value {
    let response = call(api_addr, method, params).await;
    assert_eq!(response.get("error"), None, "{method} failed: {response}");
    response["result"].clone()
}

/// The error of a call that must fail: its code, its message and its data.
async fn error(api_addr: SocketAddr, method: &str, params: Value) -> (i64, String, Value) {
    let response = call(api_addr, method, params).await;
    let error = response
        .get("error")
        .unwrap_or_else(|| panic!("{method} succeeded: {response}"));
    (
        error["code"].as_i64().unwrap(),
        error["message"].as_str().unwrap().to_string(),
        error.get("data").cloned().unwrap_or(Value::Null),
    )
}

fn hex(bytes: &[u8]) -> String {
    let mut hex = String::from("0x");
    for byte in bytes {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// A transfer of `amount` from the payer to `recipient` at `nonce`, signed with the payer's
/// key, whose price leaves room for the whole priority at the devnet's base price.
fn transfer(node: &DevnetProducer, nonce: u64, recipient: Address, amount: u128) -> Transaction {
    signed_transfer(node, PAYER, nonce, recipient, amount, PRIORITY)
}

fn signed_transfer(
    node: &DevnetProducer,
    payer: usize,
    nonce: u64,
    recipient: Address,
    amount: u128,
    tip_room: u128,
) -> Transaction {
    let key = node.accounts.key(payer);
    let body = TxBody {
        sender: key.address(),
        nonce: Nonce(nonce),
        price: Amount(u128::from(BASE_PRICE) + tip_room),
        priority: Amount(PRIORITY),
        transfers: Transfers::new(vec![Transfer {
            recipient,
            amount: Amount(amount),
        }])
        .unwrap(),
        definition: None,
    };
    let authorization = key.authorize_tx(&body.tx_hash()).unwrap();
    Transaction {
        body,
        authorization,
    }
}

async fn submit(api_addr: SocketAddr, transaction: &Transaction) -> Value {
    call(
        api_addr,
        "spq_submitTransaction",
        json!({"transaction": hex(&transaction.encode())}),
    )
    .await
}

/// The error of a submission that must be refused.
async fn refused(api_addr: SocketAddr, transaction: &Transaction) -> (i64, String, Value) {
    let response = submit(api_addr, transaction).await;
    let error = response
        .get("error")
        .unwrap_or_else(|| panic!("the submission was accepted: {response}"));
    (
        error["code"].as_i64().unwrap(),
        error["message"].as_str().unwrap().to_string(),
        error.get("data").cloned().unwrap_or(Value::Null),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transfer_sent_through_the_api_is_pooled_included_and_refused_by_code() {
    let producer = launch(&config(vec![], Some(1))).await.unwrap();
    let producer_addr = producer.handle().local_addr().unwrap();
    let api_node = launch(&config(vec![producer_addr], None)).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_server = api_node.serve_api(&PARAMS, listener).unwrap();
    let api = api_server.local_addr();
    // The submission is announced to the peers of that moment: the producer must be one.
    wait_for("the API node to reach the producer", || async {
        (api_node.handle().num_peers().await.unwrap() == 1).then_some(())
    })
    .await;

    let genesis_hash = hex(PARAMS.genesis().hash().as_bytes());
    let payer = hex(api_node.accounts.address(PAYER).as_bytes());
    // An address nobody was ever paid at: the transfer creates its record.
    let recipient_address = Address::from([0xab; 32]);
    let recipient = hex(recipient_address.as_bytes());

    // --- The network, the tip and the accounts before anything is sent. No miner runs yet,
    // so the chain stands at genesis and the pool keeps what it is given.
    assert_eq!(
        result(api, "spq_getNetwork", json!({})).await,
        json!({
            "api_version": "0.1.0",
            "network_id": 45,
            "genesis_hash": genesis_hash,
            "scheme": "SLH-BLAKE2s-128s",
            "tx_format": "transfer",
            "block_interval_secs": 10,
            "max_future_timestamp_secs": 60,
            "funded_accounts": 8,
            "node_commit": NODE_COMMIT.filter(|commit| !commit.is_empty()),
        })
    );
    assert_eq!(
        result(api, "spq_getTip", json!({})).await,
        json!({
            "hash": genesis_hash,
            "height": 0,
            "timestamp": PARAMS.genesis().timestamp,
            "next_base_price": BASE_PRICE.to_string(),
        })
    );
    let genesis_tip = json!({"hash": genesis_hash, "height": 0});
    assert_eq!(
        result(api, "spq_getAccount", json!({"address": payer})).await,
        json!({
            "tip": genesis_tip,
            "address": payer,
            "exists": true,
            "balance": FUNDED_BALANCE.to_string(),
            "nonce": 0,
            "pool_tx": null,
        })
    );
    assert_eq!(
        result(api, "spq_getAccount", json!({"address": recipient})).await,
        json!({
            "tip": genesis_tip,
            "address": recipient,
            "exists": false,
            "balance": "0",
            "nonce": 0,
            "pool_tx": null,
        })
    );

    // --- A transfer is pooled, and the reads show it.
    let paid = transfer(&api_node, 0, recipient_address, AMOUNT);
    let paid_hash = hex(paid.tx_hash().as_bytes());
    let pooled = json!({"hash": paid_hash, "status": "pool"});
    assert_eq!(submit(api, &paid).await["result"], pooled);
    // The same transaction again is found where it is.
    assert_eq!(submit(api, &paid).await["result"], pooled);
    assert_eq!(
        result(api, "spq_getTransactionStatus", json!({"hash": paid_hash})).await,
        json!({"tip": genesis_tip, "status": "pool", "price_below_base": false})
    );
    assert_eq!(
        result(api, "spq_getAccount", json!({"address": payer})).await["pool_tx"],
        json!(paid_hash)
    );
    // A read pinned to the tip it is made at succeeds.
    assert_eq!(
        result(
            api,
            "spq_getAccount",
            json!({"address": payer, "at": genesis_hash})
        )
        .await["nonce"],
        json!(0)
    );

    // --- Refusals while it waits in the pool, each under its code.
    // The account's next transaction, before this one is included.
    assert_eq!(
        refused(api, &transfer(&api_node, 1, recipient_address, AMOUNT)).await,
        (5, "NONCE_AHEAD".to_string(), json!({"expected_nonce": 0}))
    );
    // Another transaction at the same nonce that pays no more.
    assert_eq!(
        refused(api, &transfer(&api_node, 0, recipient_address, AMOUNT + 1)).await,
        (
            9,
            "MARGIN_NOT_MET".to_string(),
            json!({"pool_tx": paid_hash})
        )
    );
    // A transfer that moves nothing can never be in a block.
    assert_eq!(
        refused(api, &transfer(&api_node, 0, recipient_address, 0)).await,
        (3, "NEVER_INCLUDABLE".to_string(), Value::Null)
    );
    // A valid transaction with one bit of its signature changed.
    let mut tampered = paid.encode();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(
        error(
            api,
            "spq_submitTransaction",
            json!({"transaction": hex(&tampered)})
        )
        .await,
        (2, "INVALID_SIGNATURE".to_string(), Value::Null)
    );
    // Bytes that are not a transaction.
    let (code, message, data) =
        error(api, "spq_submitTransaction", json!({"transaction": "0x00"})).await;
    assert_eq!((code, message.as_str()), (1, "MALFORMED_TRANSACTION"));
    assert!(data["reason"].is_string(), "{data}");
    // A valid encoding with a byte after it.
    let mut trailing = paid.encode();
    trailing.push(0);
    assert_eq!(
        error(
            api,
            "spq_submitTransaction",
            json!({"transaction": hex(&trailing)})
        )
        .await
        .0,
        1
    );

    // --- A miner starts: the transfer is included, by the producer the API node relayed it to.
    let miner = launch(&config(vec![], Some(1)).miner_of_network(vec![producer_addr]))
        .await
        .unwrap();
    let included = wait_for("the transfer to be included", || async {
        let status = result(api, "spq_getTransactionStatus", json!({"hash": paid_hash})).await;
        (status["status"] == "included").then_some(status)
    })
    .await;
    // The chain stops, so the reads below are all at one tip.
    miner.shutdown().await;
    let tip = wait_for("the tip to settle", || async {
        let before = result(api, "spq_getTip", json!({})).await;
        // A fixed wait, to show that the tip did not move within it: a block the miner sealed
        // before it stopped would have arrived by then.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let after = result(api, "spq_getTip", json!({})).await;
        let producer_tip = producer.handle().tip().await.unwrap();
        (before == after && after["hash"] == json!(hex(producer_tip.hash.as_bytes())))
            .then_some(after)
    })
    .await;
    let tip_ref = json!({"hash": tip["hash"], "height": tip["height"]});
    let status = result(api, "spq_getTransactionStatus", json!({"hash": paid_hash})).await;
    let included_height = included["height"].as_u64().unwrap();
    let receipt_gas = ledger_core::tx_gas(&paid.body, 1);
    let receipt = json!({
        "gas": receipt_gas,
        "burned": (u128::from(receipt_gas) * u128::from(BASE_PRICE)).to_string(),
        "priority_fee": (u128::from(receipt_gas) * PRIORITY).to_string(),
    });
    assert_eq!(
        status,
        json!({
            "tip": tip_ref,
            "status": "included",
            "block_hash": included["block_hash"],
            "height": included_height,
            "position": 0,
            "receipt": receipt,
            "depth": tip["height"].as_u64().unwrap() - included_height + 1,
        })
    );

    // --- The block that includes it, by hash, by height, and with its bodies.
    let block = result(
        api,
        "spq_getBlock",
        json!({"block_id": included["block_hash"]}),
    )
    .await;
    assert_eq!(block["hash"], included["block_hash"]);
    assert_eq!(block["height"], json!(included_height));
    assert_eq!(block["tx_hashes"], json!([paid_hash]));
    assert_eq!(block["base_price"], json!(BASE_PRICE.to_string()));
    assert_eq!(block.get("transactions"), None);
    let with_bodies = result(
        api,
        "spq_getBlock",
        json!({"block_id": included_height, "bodies": true}),
    )
    .await;
    assert_eq!(
        with_bodies["transactions"],
        json!([{
            "hash": paid_hash,
            "sender": payer,
            "nonce": 0,
            "price": (u128::from(BASE_PRICE) + PRIORITY).to_string(),
            "priority": PRIORITY.to_string(),
            "transfers": [{"recipient": recipient, "amount": AMOUNT.to_string()}],
            "definition": null,
        }])
    );
    assert_eq!(with_bodies["receipts"], json!([receipt]));
    let mut without_bodies = with_bodies.clone();
    without_bodies.as_object_mut().unwrap().remove("receipts");
    without_bodies
        .as_object_mut()
        .unwrap()
        .remove("transactions");
    assert_eq!(without_bodies, block);
    let latest = result(api, "spq_getBlock", json!({"block_id": "latest"})).await;
    assert_eq!(latest["hash"], tip["hash"]);
    assert_eq!(latest["height"], tip["height"]);
    assert_eq!(
        result(
            api,
            "spq_getBlock",
            json!({"block_id": tip["height"].as_u64().unwrap() + 1})
        )
        .await,
        Value::Null
    );
    assert_eq!(
        result(api, "spq_getBlock", json!({"block_id": hex(&[0x77; 32])})).await,
        Value::Null
    );

    // --- The accounts after it: the amount moved, and the payer paid its gas at the base
    // price and at its priority. The block holds this transaction alone, so its gas is the
    // transaction's.
    let gas = u128::from(block["gas"].as_u64().unwrap());
    let fee = gas * (u128::from(BASE_PRICE) + PRIORITY);
    assert_eq!(
        result(api, "spq_getAccount", json!({"address": payer})).await,
        json!({
            "tip": tip_ref,
            "address": payer,
            "exists": true,
            "balance": (FUNDED_BALANCE - AMOUNT - fee).to_string(),
            "nonce": 1,
            "pool_tx": null,
        })
    );
    assert_eq!(
        result(api, "spq_getAccount", json!({"address": recipient})).await,
        json!({
            "tip": tip_ref,
            "address": recipient,
            "exists": true,
            "balance": AMOUNT.to_string(),
            "nonce": 0,
            "pool_tx": null,
        })
    );

    // --- After inclusion: the same transaction is reported included, its nonce is spent, and
    // a transfer of more than the balance is not covered.
    assert_eq!(
        submit(api, &paid).await["result"],
        json!({"hash": paid_hash, "status": "included"})
    );
    assert_eq!(
        refused(api, &transfer(&api_node, 0, recipient_address, AMOUNT + 7)).await,
        (4, "NONCE_EXPIRED".to_string(), json!({"expected_nonce": 1}))
    );
    assert_eq!(
        refused(
            api,
            &transfer(&api_node, 1, recipient_address, FUNDED_BALANCE)
        )
        .await,
        (7, "BALANCE_NOT_COVERED".to_string(), Value::Null)
    );
    // A transaction the node never saw.
    assert_eq!(
        result(
            api,
            "spq_getTransactionStatus",
            json!({"hash": hex(&[0x55; 32])})
        )
        .await,
        json!({"tip": tip_ref, "status": "unknown"})
    );

    // --- A read pinned to a block that is no longer the tip fails, and names the tip.
    assert_eq!(
        error(
            api,
            "spq_getAccount",
            json!({"address": payer, "at": genesis_hash})
        )
        .await,
        (20, "TIP_MOVED".to_string(), json!({"tip": tip_ref}))
    );
    assert_eq!(
        error(
            api,
            "spq_getTransactionStatus",
            json!({"hash": paid_hash, "at": genesis_hash})
        )
        .await
        .0,
        20
    );

    // --- Calls that are not well formed, under JSON-RPC's own codes.
    for (method, params) in [
        // Hex without its prefix, with an uppercase digit, of the wrong length.
        ("spq_getAccount", json!({"address": payer[2..]})),
        ("spq_getAccount", json!({"address": payer.to_uppercase()})),
        ("spq_getAccount", json!({"address": "0x00"})),
        // A parameter the method does not know, and a missing one.
        (
            "spq_getAccount",
            json!({"address": payer, "block": "latest"}),
        ),
        ("spq_getAccount", json!({})),
        ("spq_getTransactionStatus", json!({"hash": 7})),
        ("spq_getBlock", json!({"block_id": "newest"})),
        ("spq_getBlock", json!({"block_id": -1})),
        ("spq_submitTransaction", json!({"transaction": "0xabc"})),
        ("spq_submitTransaction", json!({"transaction": "abcd"})),
    ] {
        let (code, _, _) = error(api, method, params.clone()).await;
        assert_eq!(code, -32602, "{method} {params}");
    }
    assert_eq!(error(api, "spq_getBalance", json!({})).await.0, -32601);
    let unparsable = http(api, "POST", "/v0", &[], Some("{not json")).await;
    let unparsable: Value = serde_json::from_str(&unparsable.body).unwrap();
    assert_eq!(unparsable["error"]["code"], json!(-32700));

    // --- Batches: answered call by call, up to the cap.
    let tip_call = |id: usize| json!({"jsonrpc": "2.0", "id": id, "method": "spq_getTip"});
    let batch = Value::Array((0..50).map(tip_call).collect());
    let answer = http(api, "POST", "/v0", &[], Some(&batch.to_string())).await;
    let answers: Value = serde_json::from_str(&answer.body).unwrap();
    assert_eq!(answers.as_array().unwrap().len(), 50);
    assert!(
        answers
            .as_array()
            .unwrap()
            .iter()
            .all(|answer| answer["result"] == tip),
        "{answers}"
    );
    let over_cap = Value::Array((0..51).map(tip_call).collect());
    let answer = http(api, "POST", "/v0", &[], Some(&over_cap.to_string())).await;
    let refused_batch: Value = serde_json::from_str(&answer.body).unwrap();
    assert_eq!(
        refused_batch["error"]["code"],
        json!(-32010),
        "{refused_batch}"
    );

    // --- A request longer than the cap is refused before it is parsed.
    let long = json!({
        "jsonrpc": "2.0", "id": 1, "method": "spq_submitTransaction",
        "params": {"transaction": format!("0x{}", "00".repeat(200_000))},
    });
    let answer = http(api, "POST", "/v0", &[], Some(&long.to_string())).await;
    assert_eq!(answer.status, 413, "{}", answer.body);

    api_server.stop().await;
    // A stopped server answers nothing more.
    assert!(TcpStream::connect(api).await.is_err());
    api_node.shutdown().await;
    producer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_transfers_report_the_fees_each_paid_in_the_same_block() {
    let producer = launch(&config(vec![], Some(1))).await.unwrap();
    let producer_addr = producer.handle().local_addr().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = producer.serve_api(&PARAMS, listener).unwrap();
    let api = server.local_addr();
    // Two distinct recipients. Only the first payment creates a record. Its price also
    // caps the offered priority of three at one base unit per gas.
    let new_account = signed_transfer(&producer, PAYER, 0, Address::from([0xab; 32]), AMOUNT, 1);
    let funded_recipient = producer.accounts.address(2);
    let existing_account = signed_transfer(&producer, 5, 0, funded_recipient, AMOUNT, PRIORITY);
    for payment in [&new_account, &existing_account] {
        assert_eq!(submit(api, payment).await["result"]["status"], "pool");
    }
    wait_for("both transfers in the template", || async {
        producer
            .handle()
            .template()
            .await
            .unwrap()
            .filter(|t| t.tx_ids.len() == 2)
    })
    .await;
    let miner = launch(&config(vec![], Some(1)).miner_of_network(vec![producer_addr]))
        .await
        .unwrap();
    let new_hash = hex(new_account.tx_hash().as_bytes());
    let included = wait_for("both transfers to be mined", || async {
        let status = result(api, "spq_getTransactionStatus", json!({"hash": new_hash})).await;
        (status["status"] == "included").then_some(status)
    })
    .await;
    let hash = &included["block_hash"];
    let block = result(
        api,
        "spq_getBlock",
        json!({"block_id": hash, "bodies": true}),
    )
    .await;
    assert_eq!(block["gas"], 126_096);
    for (payment, gas, tip_per_gas) in [
        (&new_account, 73_048u64, 1u128),
        (&existing_account, 53_048, PRIORITY),
    ] {
        let id = hex(payment.tx_hash().as_bytes());
        let status = result(api, "spq_getTransactionStatus", json!({"hash": id})).await;
        assert_eq!(&status["block_hash"], hash);
        let pos = status["position"].as_u64().unwrap() as usize;
        assert_eq!(block["tx_hashes"][pos], id);
        let expected = json!({
            "gas": gas,
            "burned": (u128::from(gas) * u128::from(BASE_PRICE)).to_string(),
            "priority_fee": (u128::from(gas) * tip_per_gas).to_string(),
        });
        assert_eq!(status["receipt"], expected);
        assert_eq!(block["receipts"][pos], expected);
    }
    miner.shutdown().await;
    server.stop().await;
    producer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_port_answers_health_checks_and_preflights_and_nothing_else() {
    let node = launch(&config(vec![], None)).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_server = node.serve_api(&PARAMS, listener).unwrap();
    let api = api_server.local_addr();

    // A node alone at its genesis has nothing to catch up with.
    let health = http(api, "GET", "/health", &[], None).await;
    assert_eq!(health.status, 200, "{}", health.body);
    assert_eq!(
        serde_json::from_str::<Value>(&health.body).unwrap(),
        json!({"status": "ok", "tip_height": 0, "peers": 0})
    );
    assert_eq!(health.header("access-control-allow-origin"), Some("*"));

    // What a browser asks before a page of another origin posts JSON.
    let preflight = http(
        api,
        "OPTIONS",
        "/v0",
        &[
            "Origin: https://wallet.example",
            "Access-Control-Request-Method: POST",
            "Access-Control-Request-Headers: content-type",
        ],
        None,
    )
    .await;
    assert_eq!(preflight.status, 204);
    assert_eq!(preflight.header("access-control-allow-origin"), Some("*"));
    assert_eq!(
        preflight.header("access-control-allow-methods"),
        Some("POST, GET, OPTIONS")
    );
    assert_eq!(
        preflight.header("access-control-allow-headers"),
        Some("content-type")
    );
    assert_eq!(preflight.body, "");

    // The answer to the call itself carries the header the browser checks.
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "spq_getTip"}).to_string();
    let answer = http(
        api,
        "POST",
        "/v0",
        &["Origin: https://wallet.example"],
        Some(&request),
    )
    .await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.header("access-control-allow-origin"), Some("*"));

    // Nothing else is served: other paths, and other methods on the two paths.
    for (method, path, body, status) in [
        ("POST", "/", Some(request.as_str()), 404),
        ("POST", "/v1", Some(request.as_str()), 404),
        ("GET", "/metrics", None, 404),
        ("GET", "/v0", None, 405),
        ("POST", "/health", Some(request.as_str()), 405),
    ] {
        let answer = http(api, method, path, &[], body).await;
        assert_eq!(answer.status, status, "{method} {path}");
    }

    // The node stops while the API still listens: the health check fails and says why, and a
    // call is answered with an error, not left hanging.
    node.shutdown().await;
    let health = http(api, "GET", "/health", &[], None).await;
    assert_eq!(health.status, 503, "{}", health.body);
    assert_eq!(
        serde_json::from_str::<Value>(&health.body).unwrap(),
        json!({"status": "stopped"})
    );
    assert_eq!(health.header("access-control-allow-origin"), Some("*"));
    assert_eq!(
        error(api, "spq_getTip", json!({})).await,
        (-32603, "NODE_STOPPED".to_string(), Value::Null)
    );
    api_server.stop().await;
}

/// What the process printed so far, readable while `run` still writes to it.
#[derive(Clone, Default)]
struct Printed(Arc<Mutex<Vec<u8>>>);

impl Write for Printed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Printed {
    /// The address in the `api on` line, once it is printed.
    fn api_addr(&self) -> Option<SocketAddr> {
        let printed = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        printed
            .lines()
            .find_map(|line| line.strip_prefix("api on ")?.parse().ok())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_process_serves_the_api_where_its_configuration_says_and_stops_it_with_the_node() {
    let config = DevnetConfig {
        api_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        run_for: Some(Duration::from_secs(3)),
        ..config(vec![], None)
    };
    let printed = Printed::default();
    let mut out = printed.clone();
    let process = tokio::spawn(async move { run(&config, &mut out).await.map(|_| ()) });
    let api = wait_for("the `api on` line", || async { printed.api_addr() }).await;
    assert_eq!(
        result(api, "spq_getTip", json!({})).await["height"],
        json!(0)
    );
    // The run ends at its deadline, and the API with it.
    process.await.unwrap().unwrap();
    assert!(TcpStream::connect(api).await.is_err());
}

#[tokio::test]
async fn a_taken_api_address_fails_the_start() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let config = DevnetConfig {
        api_listen: Some(taken.local_addr().unwrap()),
        ..config(vec![], None)
    };
    let mut out = Vec::new();
    let error = run(&config, &mut out).await.unwrap_err();
    assert!(
        matches!(&error, RunError::Io(io_error) if io_error.kind() == io::ErrorKind::AddrInUse),
        "{error}"
    );
    // Nothing was started before the failure.
    assert_eq!(out, b"");
}
