import quill from "../../../vendors/quill";
import silly from "../../..";

fn make_ipv4_peer(a: u8, b: u8, c: u8, d: u8) -> silly::PeerAddress {
    var raw: u8[4] = [a, b, c, d];
    return silly::peer_address_ipv4(raw, 12345, silly::PeerOrigin.OsPeer);
}

fn make_mapped_v6_peer(a: u8, b: u8, c: u8, d: u8) -> silly::PeerAddress {
    var raw: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d];
    return silly::peer_address_ipv6(raw, 12345, silly::PeerOrigin.OsPeer);
}

fn test_ipv4_dual_stack_unification() {
    let k1 = silly::dos_canonical_key_from_text("192.0.2.5");
    let k2 = silly::dos_canonical_key_from_text("::ffff:192.0.2.5");
    let k3 = silly::dos_canonical_key_from_text("[::ffff:192.0.2.5]");
    let k4 = silly::dos_canonical_key_from_text("0:0:0:0:0:ffff:c000:0205");
    let k5 = silly::dos_canonical_key_from_peer(make_ipv4_peer(192, 0, 2, 5));
    let k6 = silly::dos_canonical_key_from_peer(make_mapped_v6_peer(192, 0, 2, 5));

    assert(k1.kind == silly::DosKeyKind.Ipv4);
    assert(silly::dos_key_eq(k1, k2));
    assert(silly::dos_key_eq(k1, k3));
    assert(silly::dos_key_eq(k1, k4));
    assert(silly::dos_key_eq(k1, k5));
    assert(silly::dos_key_eq(k1, k6));

    let seed: u64 = 0x123456789abcdef0;
    let h1 = silly::dos_hash_key(k1, seed);
    assert(h1 == silly::dos_hash_key(k2, seed));
    assert(h1 == silly::dos_hash_key(k3, seed));
    assert(h1 == silly::dos_hash_key(k4, seed));
    assert(h1 == silly::dos_hash_key(k5, seed));
    assert(h1 == silly::dos_hash_key(k6, seed));
}

fn test_ipv6_canonicalization() {
    let k1 = silly::dos_canonical_key_from_text("2001:db8::1");
    let k2 = silly::dos_canonical_key_from_text("2001:0db8::1");
    let k3 = silly::dos_canonical_key_from_text("2001:0DB8:0000:0000:0000:0000:0000:0001");
    assert(k1.kind == silly::DosKeyKind.Ipv6);
    assert(silly::dos_key_eq(k1, k2));
    assert(silly::dos_key_eq(k1, k3));
}

fn test_unix_and_empty_peers() {
    var unix_raw: u8[8] = ['/', 't', 'm', 'p', '/', 's', '.', '1'];
    let unix_peer = silly::peer_address_unix(unix_raw, silly::PeerOrigin.OsPeer);
    let ku = silly::dos_canonical_key_from_peer(unix_peer);
    assert(ku.kind == silly::DosKeyKind.Unix);
    assert(ku.bytes[0] == '/');

    let empty_peer = silly::PeerAddress {
    };
    let ke = silly::dos_canonical_key_from_peer(empty_peer);
    assert(ke.kind == silly::DosKeyKind.Empty);
    assert(silly::dos_canonical_key_from_text("").kind == silly::DosKeyKind.Empty);
    assert(silly::dos_canonical_key_from_text("not-an-ip").kind == silly::DosKeyKind.Empty);
}

fn test_forwarded_and_direct_resolution() {
    var hdrs: silly::HeaderView[..1] = [];
    hdrs.push(silly::HeaderView {
        name: "X-Forwarded-For",
        value: "198.51.100.7, 10.0.0.2",
    });
    let req = silly::Request {
        method: "GET",
        target: "/",
        headers: hdrs,
    };
    let trusted_proxy = make_ipv4_peer(10, 0, 0, 1);
    let untrusted_proxy = make_ipv4_peer(203, 0, 113, 9);
    let empty_trie = silly::CompiledTrieAddr {
    };
    var trie = silly::TrieAddr {
    };
    assert(silly::trie_addr_add(trie, "10.0.0.0/8") == silly::AclError.None);
    let trusted_trie = silly::trie_addr_view(trie);

    let k_no_trust = silly::dos_resolve_client_key(req, trusted_proxy, true, empty_trie);
    assert(silly::dos_key_eq(k_no_trust, silly::dos_canonical_key_from_text("10.0.0.1")));

    let k_spoof = silly::dos_resolve_client_key(req, untrusted_proxy, true, trusted_trie);
    assert(silly::dos_key_eq(k_spoof, silly::dos_canonical_key_from_text("203.0.113.9")));

    let k_trusted = silly::dos_resolve_client_key(req, trusted_proxy, true, trusted_trie);
    assert(silly::dos_key_eq(k_trusted, silly::dos_canonical_key_from_text("198.51.100.7")));

    let k_direct = silly::dos_resolve_client_key(req, trusted_proxy, false, trusted_trie);
    assert(silly::dos_key_eq(k_direct, silly::dos_canonical_key_from_text("10.0.0.1")));
}

fn test_hash_sensitivity() {
    let k1 = silly::dos_canonical_key_from_text("192.0.2.5");
    let k2 = silly::dos_canonical_key_from_text("192.0.2.6");
    let s1: u64 = 111111;
    let s2: u64 = 222222;
    assert(silly::dos_hash_key(k1, s1) == silly::dos_hash_key(k1, s1));
    assert(silly::dos_hash_key(k1, s1) != silly::dos_hash_key(k1, s2));
    assert(silly::dos_hash_key(k1, s1) != silly::dos_hash_key(k2, s1));
    assert(silly::dos_worker_seed() != 0);
}

fn main() {
    test_ipv4_dual_stack_unification();
    test_ipv6_canonicalization();
    test_unix_and_empty_peers();
    test_forwarded_and_direct_resolution();
    test_hash_sensitivity();
    print("dos_key_test passed\n");
}
