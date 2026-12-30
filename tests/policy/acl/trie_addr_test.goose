import quill from "../../../vendors/quill";
import silly from "../../..";

fn assert_true(cond: bool, msg: const u8[:]) {
    if !cond {
        print(msg);
        print("\n");
        assert(false);
    }
}

fn pack_trie_nodes(nodes: const silly::TrieAddrNode[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for i in nodes.len {
        let n = nodes[i];
        let c0: i64 = if n.child0 < 0 {
            (n.child0 as i64) + 4294967296
        } else {
            n.child0
        };
        out.push((c0 & 0xff) as u8);
        out.push(((c0 >> 8) & 0xff) as u8);
        out.push(((c0 >> 16) & 0xff) as u8);
        out.push(((c0 >> 24) & 0xff) as u8);
        let c1: i64 = if n.child1 < 0 {
            (n.child1 as i64) + 4294967296
        } else {
            n.child1
        };
        out.push((c1 & 0xff) as u8);
        out.push(((c1 >> 8) & 0xff) as u8);
        out.push(((c1 >> 16) & 0xff) as u8);
        out.push(((c1 >> 24) & 0xff) as u8);
        out.push(if n.terminal {
            1
        } else {
            0
        });
    }
    return out;
}

fn test_basic_cidrs() {
    var t0 = silly::TrieAddr {
    };
    assert_true(silly::trie_addr_add(t0, "0.0.0.0/0") == silly::AclError.None, "add /0");
    let v0 = silly::trie_addr_view(t0);
    assert_true(silly::trie_addr_match_ip(v0, "0.0.0.0"), "/0 matches 0.0.0.0");
    assert_true(silly::trie_addr_match_ip(v0, "192.0.2.1"), "/0 matches 192.0.2.1");
    assert_true(silly::trie_addr_match_ip(v0, "::ffff:10.0.0.1"), "/0 matches mapped v6");
    assert_true(silly::trie_addr_match_ip(v0, "[::ffff:10.0.0.1]"), "/0 matches bracketed mapped v6");
    assert_true(silly::trie_addr_match_ip(v0, "::ffff:0a00:0001"), "/0 matches hex mapped v6");
    assert_true(!silly::trie_addr_match_ip(v0, "2001:db8::1"), "/0 rejects native v6");
    assert_true(!silly::trie_addr_match_ip(v0, "not-an-ip"), "/0 rejects invalid");

    var t_exact = silly::TrieAddr {
    };
    assert_true(silly::trie_addr_add(t_exact, "10.20.30.40/32") == silly::AclError.None, "add /32");
    assert_true(silly::trie_addr_add(t_exact, "10.20.30.41") == silly::AclError.None, "add bare ip");
    let v_exact = silly::trie_addr_view(t_exact);
    assert_true(silly::trie_addr_match_ip(v_exact, "10.20.30.40"), "/32 matches exact");
    assert_true(silly::trie_addr_match_ip(v_exact, "10.20.30.41"), "bare ip matches exact");
    assert_true(!silly::trie_addr_match_ip(v_exact, "10.20.30.42"), "/32 rejects neighbor");

    var t_mask = silly::TrieAddr {
    };
    assert_true(silly::trie_addr_add(t_mask, "192.168.1.99/24") == silly::AclError.None, "add non-canonical /24");
    let v_mask = silly::trie_addr_view(t_mask);
    assert_true(silly::trie_addr_match_ip(v_mask, "192.168.1.0"), "masked /24 matches .0");
    assert_true(silly::trie_addr_match_ip(v_mask, "192.168.1.255"), "masked /24 matches .255");
    assert_true(!silly::trie_addr_match_ip(v_mask, "192.168.2.1"), "masked /24 rejects .2.1");
}

fn test_overlapping_orders() {
    var t1 = silly::TrieAddr {
    };
    assert_true(silly::trie_addr_add(t1, "10.1.2.0/24") == silly::AclError.None, "t1 add /24");
    assert_true(silly::trie_addr_add(t1, "10.0.0.0/8") == silly::AclError.None, "t1 add /8");
    let v1 = silly::trie_addr_view(t1);
    assert_true(silly::trie_addr_match_ip(v1, "10.1.2.5"), "t1 matches /24");
    assert_true(silly::trie_addr_match_ip(v1, "10.99.99.99"), "t1 matches /8");
    assert_true(!silly::trie_addr_match_ip(v1, "11.0.0.1"), "t1 rejects 11/8");

    var t2 = silly::TrieAddr {
    };
    assert_true(silly::trie_addr_add(t2, "10.0.0.0/8") == silly::AclError.None, "t2 add /8");
    assert_true(silly::trie_addr_add(t2, "10.1.2.0/24") == silly::AclError.None, "t2 add /24");
    let v2 = silly::trie_addr_view(t2);
    assert_true(silly::trie_addr_match_ip(v2, "10.1.2.5"), "t2 matches /24");
    assert_true(silly::trie_addr_match_ip(v2, "10.99.99.99"), "t2 matches /8");
    assert_true(!silly::trie_addr_match_ip(v2, "11.0.0.1"), "t2 rejects 11/8");
}

fn test_peer_address_and_format() {
    var ip: u32 = 0;
    let v4 = silly::peer_address_ipv4([192, 168, 10, 20], 443, silly::PeerOrigin.OsPeer);
    assert_true(silly::peer_address_to_ipv4(v4, ip), "peer v4");
    assert_true(ip == 0xc0a80a14, "peer v4 value");

    var formatted: u8[..46] = [];
    silly::format_ipv4_u32(ip, formatted);
    assert_true(formatted == "192.168.10.20", "format_ipv4_u32");

    let mapped = silly::peer_address_ipv6(
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 7],
        80,
        silly::PeerOrigin.OsPeer
    );
    assert_true(silly::peer_address_to_ipv4(mapped, ip), "peer mapped v6");
    assert_true(ip == 0x0a000007, "peer mapped v6 value");

    let native_v6 = silly::peer_address_ipv6(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        80,
        silly::PeerOrigin.OsPeer
    );
    assert_true(!silly::peer_address_to_ipv4(native_v6, ip), "peer native v6 rejected");

    let unix = silly::peer_address_unix("/tmp/silly.sock", silly::PeerOrigin.OsPeer);
    assert_true(!silly::peer_address_to_ipv4(unix, ip), "peer unix rejected");
}

fn test_malformed_and_rollback() {
    var t = silly::TrieAddr {
    };
    assert_true(silly::trie_addr_add(t, "10.0.0.1/33") == silly::AclError.InvalidCidr, "reject /33");
    assert_true(silly::trie_addr_add(t, "10.0.0.1/-1") == silly::AclError.InvalidCidr, "reject /-1");
    assert_true(silly::trie_addr_add(t, "10.0.0.1/") == silly::AclError.InvalidCidr, "reject trailing slash");
    assert_true(silly::trie_addr_add(t, "01.2.3.4/8") == silly::AclError.InvalidCidr, "reject leading zero");
    assert_true(silly::trie_addr_add(t, "256.0.0.1/8") == silly::AclError.InvalidCidr, "reject >255");
    assert_true(silly::trie_addr_add(t, "2001:db8::/32") == silly::AclError.InvalidCidr, "reject v6 cidr");
    assert_true(silly::trie_addr_add(t, " 10.0.0.1/8") == silly::AclError.InvalidCidr, "reject leading space");
    assert_true(silly::trie_addr_add(t, "10.0.0.1/8 ") == silly::AclError.InvalidCidr, "reject trailing space");
    assert_true(t.nodes.len == 0, "no nodes added on invalid");

    var bounded = silly::TrieAddr {
        nodes_max: 10
    };
    assert_true(silly::trie_addr_add(bounded, "10.0.0.0/8") == silly::AclError.None, "fits in 10 nodes");
    let len_before = bounded.nodes.len;
    assert_true(silly::trie_addr_add(bounded, "192.168.1.0/24") == silly::AclError.TrieLimit, "exceeds 10 nodes");
    assert_true(bounded.nodes.len == len_before, "atomic rollback on TrieLimit");
    assert_true(bounded.entry_count == 1, "entry_count unchanged on TrieLimit");

    bounded.nodes_max = 64;
    assert_true(silly::trie_addr_add(bounded, "192.168.1.0/24") == silly::AclError.None, "insert after rollback");
    let bounded_view = silly::trie_addr_view(bounded);
    assert_true(silly::trie_addr_match_ip(bounded_view, "192.168.1.42"), "match after rollback");
    assert_true(silly::trie_addr_match_ip(bounded_view, "10.0.0.1"), "existing branch intact");
}

fn test_packed_parity() {
    var t = silly::TrieAddr {
    };
    assert_true(
        silly::trie_addr_add_many(t, ["10.0.0.0/8", "192.168.1.0/24", "172.16.5.4/32"]) == silly::AclError.None,
        "add_many"
    );
    let view = silly::trie_addr_view(t);
    let packed = pack_trie_nodes(view.nodes);
    let n = view.nodes.len;

    let probes: u32[6] = [
        0x0a000001,
        0x0b000001,
        0xc0a80164,
        0xc0a80264,
        0xac100504,
        0xac100505,
    ];
    for i in probes.len {
        let p = probes[i];
        let a = silly::trie_addr_match_u32(view, p);
        let b = silly::trie_addr_match_packed(packed, 0, n, p);
        assert_true(a == b, "packed parity");
    }
}

fn main() {
    test_basic_cidrs();
    test_overlapping_orders();
    test_peer_address_and_format();
    test_malformed_and_rollback();
    test_packed_parity();
    print("ACL trie_addr_test passed\n");
}
