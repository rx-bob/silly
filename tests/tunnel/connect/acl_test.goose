import quill from "../../../vendors/quill";
import silly from "../../..";

fn make_v4(a: u8, b: u8, c: u8, d: u8, port: i32) -> silly_transport::Endpoint {
    var ep = silly_transport::Endpoint {
        family: 4,
        port: port,
        scope: 0,
    };
    ep.address[0] = a;
    ep.address[1] = b;
    ep.address[2] = c;
    ep.address[3] = d;
    return ep;
}

fn make_v6(bytes: u8[16], port: i32) -> silly_transport::Endpoint {
    var ep = silly_transport::Endpoint {
        family: 6,
        port: port,
        scope: 0,
    };
    var i: i64 = 0;
    while i < 16 {
        ep.address[i] = bytes[i];
        i += 1;
    }
    return ep;
}

fn rules_equal(a: silly::ConnectAclRule, b: silly::ConnectAclRule) -> bool {
    if a.action != b.action || a.family != b.family || a.prefix_len != b.prefix_len {
        return false;
    }
    if a.port_min != b.port_min || a.port_max != b.port_max {
        return false;
    }
    var i: i64 = 0;
    while i < 16 {
        if a.address[i] != b.address[i] {
            return false;
        }
        i += 1;
    }
    return true;
}

fn test_parse_valid_and_equivalence() {
    var r1: silly::ConnectAclRule = silly::ConnectAclRule {
    };
    var r2: silly::ConnectAclRule = silly::ConnectAclRule {
    };
    assert(silly::parse_connect_acl_rule("+192.168.0.0:443/24", r1));
    assert(silly::parse_connect_acl_rule("+192.168.0.0/24:443", r2));
    assert(rules_equal(r1, r2));
    assert(r1.action == silly::ConnectAclAction.Allow);
    assert(r1.family == silly::ConnectAclFamily.Ipv4);
    assert(r1.prefix_len == 24);
    assert(r1.port_min == 443);
    assert(r1.port_max == 443);

    var r3: silly::ConnectAclRule = silly::ConnectAclRule {
    };
    var r4: silly::ConnectAclRule = silly::ConnectAclRule {
    };
    assert(silly::parse_connect_acl_rule("+[2001:db8::]:443/32", r3));
    assert(silly::parse_connect_acl_rule("+[2001:db8::]/32:443", r4));
    assert(rules_equal(r3, r4));
    assert(r3.family == silly::ConnectAclFamily.Ipv6);
    assert(r3.prefix_len == 32);

    var r5: silly::ConnectAclRule = silly::ConnectAclRule {
    };
    assert(silly::parse_connect_acl_rule("-192.168.1.99/24:80-443", r5));
    assert(r5.address[0] == 192);
    assert(r5.address[1] == 168);
    assert(r5.address[2] == 1);
    assert(r5.address[3] == 0);
    assert(r5.port_min == 80);
    assert(r5.port_max == 443);

    var r6: silly::ConnectAclRule = silly::ConnectAclRule {
    };
    assert(silly::parse_connect_acl_rule("+*:80-443", r6));
    assert(r6.family == silly::ConnectAclFamily.Any);
    assert(r6.port_min == 80);
    assert(r6.port_max == 443);

    var r7: silly::ConnectAclRule = silly::ConnectAclRule {
    };
    assert(silly::parse_connect_acl_rule("-[::1]/128", r7));
    assert(r7.port_min == 1);
    assert(r7.port_max == 65535);
}

fn test_parse_malformed_rejected() {
    var r: silly::ConnectAclRule = silly::ConnectAclRule {
    };
    assert(!silly::parse_connect_acl_rule("", r));
    assert(!silly::parse_connect_acl_rule("+", r));
    assert(!silly::parse_connect_acl_rule("192.168.0.1", r));
    assert(!silly::parse_connect_acl_rule("+192.168.0.1 ", r));
    assert(!silly::parse_connect_acl_rule("+ 192.168.0.1", r));
    assert(!silly::parse_connect_acl_rule("+192.168.0.1\x00", r));
    assert(!silly::parse_connect_acl_rule("+2001:db8::1", r));
    assert(!silly::parse_connect_acl_rule("+*/24", r));
    assert(!silly::parse_connect_acl_rule("+192.168.0.0/33", r));
    assert(!silly::parse_connect_acl_rule("+[2001:db8::]/129", r));
    assert(!silly::parse_connect_acl_rule("+192.168.0.0/24/16", r));
    assert(!silly::parse_connect_acl_rule("+192.168.0.0:80:443", r));
    assert(!silly::parse_connect_acl_rule("+192.168.0.0:0", r));
    assert(!silly::parse_connect_acl_rule("+192.168.0.0:65536", r));
    assert(!silly::parse_connect_acl_rule("+192.168.0.0:443-80", r));
    assert(!silly::parse_connect_acl_rule("+192.168.0.0:080", r));
    assert(!silly::parse_connect_acl_rule("+192.168.0.0/08", r));
    assert(!silly::parse_connect_acl_rule("+[2001:db8::]extra", r));
}

fn test_evaluate_precedence_and_unspecified() {
    var rules: silly::ConnectAclRule[..4] = [];
    var r: silly::ConnectAclRule = silly::ConnectAclRule {
    };
    assert(silly::parse_connect_acl_rule("-127.0.0.0/8", r));
    rules.push(r);
    assert(silly::parse_connect_acl_rule("+*:443", r));
    rules.push(r);

    let ok_ep = make_v4(93, 184, 216, 34, 443);
    assert(silly::evaluate_connect_acl(rules[..], ok_ep) == silly::ConnectFailureKind.None);

    let denied_port = make_v4(93, 184, 216, 34, 80);
    assert(silly::evaluate_connect_acl(rules[..], denied_port) == silly::ConnectFailureKind.AclDenied);

    let loopback = make_v4(127, 0, 0, 1, 443);
    assert(silly::evaluate_connect_acl(rules[..], loopback) == silly::ConnectFailureKind.AclDenied);

    var allow_all: silly::ConnectAclRule[..1] = [];
    assert(silly::parse_connect_acl_rule("+*", r));
    allow_all.push(r);

    assert(
        silly::evaluate_connect_acl(allow_all[..], make_v4(0, 0, 0, 0, 443))
        == silly::ConnectFailureKind.UnspecifiedAddress,
    );
    assert(
        silly::evaluate_connect_acl(allow_all[..], make_v4(0, 1, 2, 3, 80))
        == silly::ConnectFailureKind.UnspecifiedAddress,
    );
    let unspec_v6: u8[16] = [0; 16];
    assert(
        silly::evaluate_connect_acl(allow_all[..], make_v6(unspec_v6, 443))
        == silly::ConnectFailureKind.UnspecifiedAddress,
    );
    var mapped_unspec: u8[16] = [0; 16];
    mapped_unspec[10] = 255;
    mapped_unspec[11] = 255;
    assert(
        silly::evaluate_connect_acl(allow_all[..], make_v6(mapped_unspec, 443))
        == silly::ConnectFailureKind.UnspecifiedAddress,
    );
}

fn test_dual_stack_canonicalization_and_batch_filter() {
    var rules: silly::ConnectAclRule[..2] = [];
    var r: silly::ConnectAclRule = silly::ConnectAclRule {
    };
    assert(silly::parse_connect_acl_rule("-127.0.0.0/8", r));
    rules.push(r);
    assert(silly::parse_connect_acl_rule("+*", r));
    rules.push(r);

    var mapped_lo: u8[16] = [0; 16];
    mapped_lo[10] = 255;
    mapped_lo[11] = 255;
    mapped_lo[12] = 127;
    mapped_lo[15] = 1;
    assert(
        silly::evaluate_connect_acl(rules[..], make_v6(mapped_lo, 443))
        == silly::ConnectFailureKind.AclDenied,
    );

    var compat_lo: u8[16] = [0; 16];
    compat_lo[12] = 127;
    compat_lo[15] = 1;
    assert(
        silly::evaluate_connect_acl(rules[..], make_v6(compat_lo, 443))
        == silly::ConnectFailureKind.AclDenied,
    );

    var mapped_pub: u8[16] = [0; 16];
    mapped_pub[10] = 255;
    mapped_pub[11] = 255;
    mapped_pub[12] = 93;
    mapped_pub[13] = 184;
    mapped_pub[14] = 216;
    mapped_pub[15] = 34;

    var raw: silly_transport::Endpoint[..4] = [];
    raw.push(make_v6(mapped_lo, 443));
    raw.push(make_v4(93, 184, 216, 34, 443));
    raw.push(make_v6(mapped_pub, 443));

    var approved: silly_transport::Endpoint[..silly::CONNECT_CANDIDATES_MAX] = [];
    var first_denial = silly::ConnectFailureKind.None;
    let count = silly::filter_connect_endpoints(rules[..], raw[..], approved, first_denial);
    assert(count == 1);
    assert(approved.len == 1);
    assert(approved[0].family == 4);
    assert(approved[0].address[0] == 93);
    assert(first_denial == silly::ConnectFailureKind.AclDenied);
}

fn main() {
    test_parse_valid_and_equivalence();
    test_parse_malformed_rejected();
    test_evaluate_precedence_and_unspecified();
    test_dual_stack_canonicalization_and_batch_filter();
}
