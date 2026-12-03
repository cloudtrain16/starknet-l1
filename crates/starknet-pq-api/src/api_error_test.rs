use serde_json::json;
use starknet_pq_p2p::hash::Digest;

use serde_json::Value;

use super::*;

fn tip_ref() -> TipRef {
    TipRef {
        hash: format!("0x{}", "aa".repeat(32)),
        height: 9,
    }
}

/// Every error with its code, its name and its data: the table of the design's "Errors".
fn errors() -> Vec<(ApiError, i32, &'static str, Option<Value>)> {
    vec![
        (
            ApiError::MalformedTransaction {
                reason: "short".to_string(),
            },
            1,
            "MALFORMED_TRANSACTION",
            Some(json!({"reason": "short"})),
        ),
        (ApiError::InvalidSignature, 2, "INVALID_SIGNATURE", None),
        (ApiError::NeverIncludable, 3, "NEVER_INCLUDABLE", None),
        (
            ApiError::NonceExpired { expected_nonce: 4 },
            4,
            "NONCE_EXPIRED",
            Some(json!({"expected_nonce": 4})),
        ),
        (
            ApiError::NonceAhead {
                expected_nonce: u64::MAX,
            },
            5,
            "NONCE_AHEAD",
            Some(json!({"expected_nonce": u64::MAX})),
        ),
        (ApiError::GasAboveMax, 6, "GAS_ABOVE_MAX", None),
        (ApiError::BalanceNotCovered, 7, "BALANCE_NOT_COVERED", None),
        (ApiError::PoolFull, 8, "POOL_FULL", None),
        (
            ApiError::MarginNotMet {
                pool_tx: Some(TxHash(Digest([3; 32]))),
            },
            9,
            "MARGIN_NOT_MET",
            Some(json!({"pool_tx": format!("0x{}", "03".repeat(32))})),
        ),
        (
            ApiError::MarginNotMet { pool_tx: None },
            9,
            "MARGIN_NOT_MET",
            Some(json!({"pool_tx": null})),
        ),
        (ApiError::WaitingFull, 10, "WAITING_FULL", None),
        (
            ApiError::TipMoved { tip: tip_ref() },
            20,
            "TIP_MOVED",
            Some(json!({"tip": {"hash": format!("0x{}", "aa".repeat(32)), "height": 9}})),
        ),
        (ApiError::NodeStopped, -32603, "NODE_STOPPED", None),
    ]
}

#[test]
fn every_error_has_its_code_its_name_and_its_data() {
    for (error, code, name, data) in errors() {
        assert_eq!(error.code(), code, "{error:?}");
        assert_eq!(error.name(), name, "{error:?}");
        assert_eq!(error.data(), data, "{error:?}");
        let object = ErrorObjectOwned::from(error.clone());
        assert_eq!(object.code(), code);
        assert_eq!(object.message(), name);
        let object_data = object
            .data()
            .map(|raw| serde_json::from_str::<Value>(raw.get()).unwrap());
        assert_eq!(object_data, data, "{error:?}");
    }
}

#[test]
fn no_two_reasons_share_a_code_and_none_is_a_code_json_rpc_reserves() {
    let mut codes: Vec<(i32, &str)> = errors()
        .into_iter()
        .map(|(_, code, name, _)| (code, name))
        .collect();
    codes.sort_unstable();
    codes.dedup();
    let distinct_codes: std::collections::BTreeSet<i32> =
        codes.iter().map(|(code, _)| *code).collect();
    assert_eq!(distinct_codes.len(), codes.len(), "{codes:?}");
    // JSON-RPC reserves -32768 to -32000; only the internal error is one of them.
    for (code, name) in codes {
        assert!(
            !(-32768..=-32000).contains(&code) || name == "NODE_STOPPED",
            "{name} has the reserved code {code}"
        );
    }
}
