import quill from "../../../vendors/quill";
import silly from "../../..";

fn assert_true(cond: bool, msg: const u8[:]) {
    if !cond {
        print("ASSERTION FAILED: ");
        print(msg);
        print("\n");
        assert(false);
    }
}

fn assert_eq_u8_slice(actual: const u8[:], expected: const u8[:], msg: const u8[:]) {
    if actual != expected {
        print("ASSERTION FAILED: ");
        print(msg);
        print(" got=");
        print(actual);
        print(" expected=");
        print(expected);
        print("\n");
        assert(false);
    }
}

fn make_ipv4_peer(
    text: const u8[:],
    b0: u8,
    b1: u8,
    b2: u8,
    b3: u8,
    origin: silly::PeerOrigin
) -> silly::PeerAddress {
    var peer = silly::PeerAddress {
        family: silly::PeerFamily.Ipv4,
        origin: origin,
    };
    peer.raw.push(b0);
    peer.raw.push(b1);
    peer.raw.push(b2);
    peer.raw.push(b3);
    for ch in text {
        peer.text.push(ch);
    }
    return peer;
}

fn make_mapped_v6_peer(
    text: const u8[:],
    b0: u8,
    b1: u8,
    b2: u8,
    b3: u8,
    origin: silly::PeerOrigin
) -> silly::PeerAddress {
    var peer = silly::PeerAddress {
        family: silly::PeerFamily.Ipv6,
        origin: origin,
    };
    var i: i64 = 0;
    while i < 10 {
        peer.raw.push(0);
        i += 1;
    }
    peer.raw.push(255);
    peer.raw.push(255);
    peer.raw.push(b0);
    peer.raw.push(b1);
    peer.raw.push(b2);
    peer.raw.push(b3);
    for ch in text {
        peer.text.push(ch);
    }
    return peer;
}

fn make_native_v6_peer(text: const u8[:], origin: silly::PeerOrigin) -> silly::PeerAddress {
    var peer = silly::PeerAddress {
        family: silly::PeerFamily.Ipv6,
        origin: origin,
    };
    var i: i64 = 0;
    while i < 15 {
        peer.raw.push(0);
        i += 1;
    }
    peer.raw.push(1);
    for ch in text {
        peer.text.push(ch);
    }
    return peer;
}

fn append_bytes(buf: u8[>..]&, s: const u8[:]) {
    for ch in s {
        buf.push(ch);
    }
}

fn make_req_with_xff(
    hdrs: silly::HeaderView[>..]&,
    xff1: const u8[:],
    xff2: const u8[:]
) -> silly::Request {
    if xff1.len > 0 {
        hdrs.push(silly::HeaderView {
            name: "X-Forwarded-For",
            value: xff1,
        });
    }
    if xff2.len > 0 {
        hdrs.push(silly::HeaderView {
            name: "X-Forwarded-For",
            value: xff2,
        });
    }
    return silly::Request {
        method: "GET",
        target: "/",
        headers: hdrs,
    };
}

fn build_trusted_trie(trie: silly::TrieAddr&) {
    assert_true(silly::trie_addr_add(trie, "10.0.0.0/8") == silly::AclError.None, "add 10.0.0.0/8");
    assert_true(silly::trie_addr_add(trie, "192.168.1.0/24") == silly::AclError.None, "add 192.168.1.0/24");
}

fn test_direct_peers(trusted: silly::CompiledTrieAddr) {
    var h: silly::HeaderView[>..] = [];
    let req = make_req_with_xff(h, "203.0.113.99", "");
    let os_peer = make_ipv4_peer("10.0.0.5", 10, 0, 0, 5, silly::PeerOrigin.OsPeer);
    let r1 = silly::resolve_client_ip_from_endpoints(req, os_peer, silly::AclAddrSource.Direct, trusted);
    assert_true(r1.valid && r1.has_ipv4, "os_peer valid");
    assert_true(r1.source == silly::ClientIpSource.DirectPeer, "os_peer source");
    assert_eq_u8_slice(r1.text, "10.0.0.5", "os_peer text");

    let pp1 = make_ipv4_peer("10.0.0.6", 10, 0, 0, 6, silly::PeerOrigin.ProxyV1);
    let r2 = silly::resolve_client_ip_from_endpoints(req, pp1, silly::AclAddrSource.Direct, trusted);
    assert_true(r2.source == silly::ClientIpSource.ProxyProtocol, "proxy_v1 source");
    assert_eq_u8_slice(r2.text, "10.0.0.6", "proxy_v1 text");

    let pp2 = make_mapped_v6_peer("::ffff:10.0.0.7", 10, 0, 0, 7, silly::PeerOrigin.ProxyV2);
    let r3 = silly::resolve_client_ip_from_endpoints(req, pp2, silly::AclAddrSource.Direct, trusted);
    assert_true(r3.valid && r3.has_ipv4, "mapped v6 valid");
    assert_true(r3.family == silly::PeerFamily.Ipv4, "mapped v6 normalized to Ipv4");
    assert_true(r3.source == silly::ClientIpSource.ProxyProtocol, "mapped v6 source");
    assert_eq_u8_slice(r3.text, "10.0.0.7", "mapped v6 text");

    let v6 = make_native_v6_peer("2001:db8::1", silly::PeerOrigin.OsPeer);
    let r4 = silly::resolve_client_ip_from_endpoints(req, v6, silly::AclAddrSource.Forwarded, trusted);
    assert_true(r4.valid && !r4.has_ipv4, "native v6 no ipv4");
    assert_true(r4.family == silly::PeerFamily.Ipv6, "native v6 family");
    assert_eq_u8_slice(r4.text, "2001:db8::1", "native v6 text");
}

fn test_untrusted_and_empty(trusted: silly::CompiledTrieAddr) {
    let empty_trie = silly::CompiledTrieAddr {
    };
    let trusted_peer = make_ipv4_peer("10.0.0.5", 10, 0, 0, 5, silly::PeerOrigin.OsPeer);
    var h: silly::HeaderView[>..] = [];
    let req = make_req_with_xff(h, "203.0.113.50", "");

    let r1 = silly::resolve_client_ip_from_endpoints(req, trusted_peer, silly::AclAddrSource.Forwarded, empty_trie);
    assert_true(r1.source == silly::ClientIpSource.DirectPeer, "empty trusted ignores XFF");
    assert_eq_u8_slice(r1.text, "10.0.0.5", "empty trusted returns direct");

    let untrusted_peer = make_ipv4_peer("198.51.100.2", 198, 51, 100, 2, silly::PeerOrigin.OsPeer);
    let r2 = silly::resolve_client_ip_from_endpoints(req, untrusted_peer, silly::AclAddrSource.Forwarded, trusted);
    assert_true(r2.source == silly::ClientIpSource.DirectPeer, "untrusted peer ignores XFF");
    assert_eq_u8_slice(r2.text, "198.51.100.2", "untrusted peer returns direct");
}

fn test_xff_chains(trusted: silly::CompiledTrieAddr) {
    let proxy = make_ipv4_peer("10.0.0.1", 10, 0, 0, 1, silly::PeerOrigin.ProxyV2);
    var h1: silly::HeaderView[>..] = [];
    let req_multi = make_req_with_xff(h1, "1.2.3.4, 203.0.113.10", "192.168.1.5, 10.0.0.2");
    let r1 = silly::resolve_client_ip_from_endpoints(req_multi, proxy, silly::AclAddrSource.Forwarded, trusted);
    assert_true(r1.valid && r1.has_ipv4, "multi-header valid");
    assert_true(r1.source == silly::ClientIpSource.ForwardedHeader, "multi-header source");
    assert_eq_u8_slice(r1.text, "203.0.113.10", "spoofed leftward ignored");

    var h2: silly::HeaderView[>..] = [];
    let req_bad = make_req_with_xff(h2, "203.0.113.10, not-an-ip, 10.0.0.2", "");
    let r2 = silly::resolve_client_ip_from_endpoints(req_bad, proxy, silly::AclAddrSource.Forwarded, trusted);
    assert_true(r2.source == silly::ClientIpSource.ForwardedHeader, "malformed halts at last trusted");
    assert_eq_u8_slice(r2.text, "10.0.0.2", "malformed returns last trusted");

    var h3: silly::HeaderView[>..] = [];
    let req_all_trusted = make_req_with_xff(h3, "10.0.0.9, 192.168.1.10", "");
    let r3 = silly::resolve_client_ip_from_endpoints(req_all_trusted, proxy, silly::AclAddrSource.Forwarded, trusted);
    assert_true(r3.source == silly::ClientIpSource.ForwardedHeader, "all trusted source");
    assert_eq_u8_slice(r3.text, "10.0.0.9", "all trusted returns leftmost");

    var chain: u8[>..] = [];
    append_bytes(chain, "203.0.113.77");
    var i: i64 = 0;
    while i < 65 {
        append_bytes(chain, ", 10.0.0.2");
        i += 1;
    }
    var h4: silly::HeaderView[>..] = [];
    let req_cap = make_req_with_xff(h4, chain, "");
    let r4 = silly::resolve_client_ip_from_endpoints(req_cap, proxy, silly::AclAddrSource.Forwarded, trusted);
    assert_eq_u8_slice(r4.text, "10.0.0.2", ">64 hop cap stops at 64th hop");
}

fn main() {
    var trie = silly::TrieAddr {
    };
    build_trusted_trie(trie);
    let trusted = silly::trie_addr_view(trie);
    test_direct_peers(trusted);
    test_untrusted_and_empty(trusted);
    test_xff_chains(trusted);
    print("ACL client_ip_test passed\n");
}
