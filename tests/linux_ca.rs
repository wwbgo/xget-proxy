#![cfg(target_os = "linux")]

use xget_proxy::ca;

#[test]
fn linux_reports_distinct_trust_scopes() {
    assert_eq!(
        ca::trust_store_name(false),
        "Ubuntu user p11-kit trust store"
    );
    assert_eq!(ca::trust_store_name(true), "Ubuntu system CA trust store");
}

#[test]
fn linux_client_hints_do_not_require_system_trust() {
    let hints =
        ca::format_client_setup_hints(std::path::Path::new("/tmp/a b.crt"), "127.0.0.1:17890");
    assert!(hints.contains("PIP_CERT='/tmp/a b.crt'"));
    assert!(hints.contains("CURL_CA_BUNDLE='/tmp/a b.crt'"));
    assert!(hints.contains("UV_NATIVE_TLS"));
    assert!(!hints.contains("Schannel"));
}
