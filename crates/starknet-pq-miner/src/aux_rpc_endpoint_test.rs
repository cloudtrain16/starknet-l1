use super::*;

#[test]
fn an_endpoint_is_an_http_url_with_a_host() {
    let endpoint = |host_and_port: &str, path: &str| AuxRpcEndpoint {
        host_and_port: host_and_port.to_owned(),
        path: path.to_owned(),
    };
    assert_eq!(
        AuxRpcEndpoint::from_url("http://127.0.0.1:8336"),
        Ok(endpoint("127.0.0.1:8336", "/"))
    );
    assert_eq!(
        AuxRpcEndpoint::from_url("http://producer.example/"),
        Ok(endpoint("producer.example:80", "/"))
    );
    assert_eq!(
        AuxRpcEndpoint::from_url("http://[::1]:8336/mining"),
        Ok(endpoint("[::1]:8336", "/mining"))
    );
    // A URL without a path, with and without a query, asks for `/`.
    assert_eq!(
        AuxRpcEndpoint::from_url("http://producer.example"),
        Ok(endpoint("producer.example:80", "/"))
    );
    assert_eq!(
        AuxRpcEndpoint::from_url("http://127.0.0.1:8336?wallet=x"),
        Ok(endpoint("127.0.0.1:8336", "/?wallet=x"))
    );
    assert_eq!(
        AuxRpcEndpoint::from_url("http://127.0.0.1:8336/mining?wallet=x"),
        Ok(endpoint("127.0.0.1:8336", "/mining?wallet=x"))
    );
    assert_eq!(
        AuxRpcEndpoint::from_url("http://127.0.0.1:65535"),
        Ok(endpoint("127.0.0.1:65535", "/"))
    );
    // A port that is none is refused, not read as the default.
    for url in [
        "http://127.0.0.1:65536",
        "http://127.0.0.1:83360/",
        "http://127.0.0.1:abc",
        "http://127.0.0.1:",
        "http://127.0.0.1:-1",
        "http://127.0.0.1:+8336",
        "http://127.0.0.1:0",
    ] {
        assert_eq!(
            AuxRpcEndpoint::from_url(url),
            Err(EndpointError::InvalidPort),
            "{url}"
        );
    }
    for url in [
        "http://user:pass@127.0.0.1:8336",
        "http://user@127.0.0.1:8336",
        "http://@127.0.0.1",
    ] {
        assert_eq!(
            AuxRpcEndpoint::from_url(url),
            Err(EndpointError::UserInUrl),
            "{url}"
        );
    }
    assert_eq!(
        AuxRpcEndpoint::from_url("http://127.0.0.1:1"),
        Ok(endpoint("127.0.0.1:1", "/"))
    );
    for url in ["http://:8336", "http://[]:8336", "http://[]"] {
        assert_eq!(
            AuxRpcEndpoint::from_url(url),
            Err(EndpointError::NoHost),
            "{url}"
        );
    }
    assert_eq!(
        AuxRpcEndpoint::from_url("https://127.0.0.1:8336"),
        Err(EndpointError::NotHttp)
    );
    assert_eq!(
        AuxRpcEndpoint::from_url("127.0.0.1:8336"),
        Err(EndpointError::NotHttp)
    );
    assert_eq!(
        AuxRpcEndpoint::from_url("/mining"),
        Err(EndpointError::NotHttp)
    );
    assert_eq!(
        AuxRpcEndpoint::from_url("http://"),
        Err(EndpointError::NotAUrl)
    );
    assert_eq!(
        AuxRpcEndpoint::from_url("not a url"),
        Err(EndpointError::NotAUrl)
    );
    assert_eq!(AuxRpcEndpoint::from_url(""), Err(EndpointError::NotAUrl));
}
