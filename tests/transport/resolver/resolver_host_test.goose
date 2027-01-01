import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import silly.src.transport.listen_endpoints;
import silly.src.transport.resolver.resolver_host;
import silly.src.transport.resolver.resolver_types;

fn test_options_bounds() {
    assert(silly::valid_resolver_options(silly::ResolverOptions {
    }));
    assert(!silly::valid_resolver_options(silly::ResolverOptions {
        max_threads: 0,
        ..
    }));
    assert(silly::valid_resolver_options(silly::ResolverOptions {
        max_threads: 1,
        ..
    }));
    assert(silly::valid_resolver_options(silly::ResolverOptions {
        max_threads: 64,
        ..
    }));
    assert(!silly::valid_resolver_options(silly::ResolverOptions {
        max_threads: 65,
        ..
    }));
    assert(!silly::valid_resolver_options(silly::ResolverOptions {
        max_pending: 0,
        ..
    }));
    assert(silly::valid_resolver_options(silly::ResolverOptions {
        max_pending: 1,
        ..
    }));
    assert(silly::valid_resolver_options(silly::ResolverOptions {
        max_pending: 256,
        ..
    }));
    assert(!silly::valid_resolver_options(silly::ResolverOptions {
        max_pending: 257,
        ..
    }));
    assert(!silly::valid_resolver_options(silly::ResolverOptions {
        timeout_ms: 0,
        ..
    }));
    assert(silly::valid_resolver_options(silly::ResolverOptions {
        timeout_ms: 1,
        ..
    }));
    assert(silly::valid_resolver_options(silly::ResolverOptions {
        timeout_ms: 300000,
        ..
    }));
    assert(!silly::valid_resolver_options(silly::ResolverOptions {
        timeout_ms: 300001,
        ..
    }));
}

fn test_numeric_and_mapped_v6() {
    var ep = silly_transport::Endpoint {
    };
    assert(silly::classify_resolver_host("127.0.0.1", 443, ep) == silly::HostClassify.Numeric);
    assert(ep.family == 4);
    assert(ep.port == 443);
    assert(ep.address[0] == 127);
    assert(ep.address[3] == 1);

    assert(silly::classify_resolver_host("::1", 443, ep) == silly::HostClassify.Numeric);
    assert(ep.family == 6);
    assert(ep.port == 443);
    assert(ep.address[15] == 1);

    assert(silly::classify_resolver_host("[::1]", 8443, ep) == silly::HostClassify.Numeric);
    assert(ep.family == 6);
    assert(ep.port == 8443);
    assert(ep.address[15] == 1);

    assert(silly::classify_resolver_host("2001:db8::1", 80, ep) == silly::HostClassify.Numeric);
    assert(ep.family == 6);
    assert(ep.address[0] == 32);
    assert(ep.address[1] == 1);
    assert(ep.address[15] == 1);

    assert(silly::classify_resolver_host("::ffff:127.0.0.1", 443, ep) == silly::HostClassify.Numeric);
    assert(ep.family == 4);
    assert(ep.scope == 0);
    assert(ep.port == 443);
    assert(ep.address[0] == 127);
    assert(ep.address[1] == 0);
    assert(ep.address[2] == 0);
    assert(ep.address[3] == 1);
    assert(ep.address[10] == 0);
    assert(ep.address[11] == 0);

    assert(silly::classify_resolver_host("[::ffff:127.0.0.1]", 80, ep) == silly::HostClassify.Numeric);
    assert(ep.family == 4);
    assert(ep.scope == 0);
    assert(ep.address[0] == 127);
    assert(ep.address[3] == 1);

    assert(silly::classify_resolver_host("[127.0.0.1]", 80, ep) == silly::HostClassify.Invalid);
    assert(silly::classify_resolver_host("fe80::1%eth0", 80, ep) == silly::HostClassify.Invalid);
}

fn test_host_and_authority_validation() {
    var ep = silly_transport::Endpoint {
    };
    assert(silly::classify_resolver_host("example.com", 443, ep) == silly::HostClassify.Hostname);
    assert(silly::classify_resolver_host("example.com.", 443, ep) == silly::HostClassify.Hostname);
    assert(silly::classify_resolver_host("localhost", 80, ep) == silly::HostClassify.Hostname);

    assert(silly::classify_resolver_host("", 80, ep) == silly::HostClassify.Invalid);
    assert(silly::classify_resolver_host("a..b", 80, ep) == silly::HostClassify.Invalid);
    assert(silly::classify_resolver_host(".example.com", 80, ep) == silly::HostClassify.Invalid);
    assert(silly::classify_resolver_host("-example.com", 80, ep) == silly::HostClassify.Invalid);
    assert(silly::classify_resolver_host("example-.com", 80, ep) == silly::HostClassify.Invalid);
    assert(silly::classify_resolver_host("0177.0.0.1", 80, ep) == silly::HostClassify.Invalid);
    assert(silly::classify_resolver_host("2130706433", 80, ep) == silly::HostClassify.Invalid);
    assert(silly::classify_resolver_host("127.1", 80, ep) == silly::HostClassify.Invalid);
    assert(silly::classify_resolver_host("bad host", 80, ep) == silly::HostClassify.Invalid);
    assert(silly::classify_resolver_host("bad\r\nhost", 80, ep) == silly::HostClassify.Invalid);

    var nul_host: u8[4] = ['a', 0, 'b', 'c'];
    assert(!silly::validate_resolver_host(nul_host));

    var label64: u8[64] = ['a'; 64];
    assert(!silly::validate_resolver_host(label64));

    var host254: u8[254] = ['a'; 254];
    host254[63] = '.';
    host254[127] = '.';
    host254[191] = '.';
    assert(!silly::validate_resolver_host(host254));

    assert(silly::parse_resolver_port("0") == 0);
    assert(silly::parse_resolver_port("080") == 0);
    assert(silly::parse_resolver_port("65536") == 0);
    assert(silly::parse_resolver_port("1") == 1);
    assert(silly::parse_resolver_port("65535") == 65535);

    let a1 = silly::parse_resolver_authority("example.com:443");
    assert(a1.ok);
    assert(a1.port == 443);
    assert(a1.host[..] == "example.com");

    let a2 = silly::parse_resolver_authority("[::1]:443");
    assert(a2.ok);
    assert(a2.port == 443);
    assert(a2.host[..] == "::1");

    let a3 = silly::parse_resolver_authority("::1:443");
    assert(!a3.ok);
    assert(a3.status == silly::ResolverStatus.InvalidHost);

    let a4 = silly::parse_resolver_authority(":80");
    assert(!a4.ok);
    assert(a4.status == silly::ResolverStatus.InvalidHost);

    let a5 = silly::parse_resolver_authority("[127.0.0.1]:80");
    assert(!a5.ok);
    assert(a5.status == silly::ResolverStatus.InvalidHost);

    let a6 = silly::parse_resolver_authority("example.com:0");
    assert(!a6.ok);
    assert(a6.status == silly::ResolverStatus.InvalidPort);
}

fn test_endpoint_dedup_and_truncation() {
    var eps: silly_transport::Endpoint[..silly::RESOLVER_ENDPOINTS_MAX] = [];
    var truncated = false;
    var mapped = silly_transport::Endpoint {
        family: 6,
        port: 443,
        scope: 2,
        ..
    };
    mapped.address[10] = 255;
    mapped.address[11] = 255;
    mapped.address[12] = 127;
    mapped.address[15] = 1;
    silly::append_unique_endpoint(eps, mapped, truncated);

    var v4 = silly_transport::Endpoint {
        family: 4,
        port: 443,
        scope: 0,
        ..
    };
    v4.address[0] = 127;
    v4.address[3] = 1;
    silly::append_unique_endpoint(eps, v4, truncated);

    var v6 = silly_transport::Endpoint {
        family: 6,
        port: 443,
        scope: 0,
        ..
    };
    v6.address[0] = 32;
    v6.address[1] = 1;
    v6.address[15] = 1;
    silly::append_unique_endpoint(eps, v6, truncated);
    silly::append_unique_endpoint(eps, v6, truncated);

    assert(eps.len == 2);
    assert(!truncated);
    assert(eps[0].family == 4);
    assert(eps[0].scope == 0);
    assert(eps[0].address[0] == 127);
    assert(eps[1].family == 6);
    assert(eps[1].address[0] == 32);

    for i in 20 {
        var extra = silly_transport::Endpoint {
            family: 4,
            port: 80,
            ..
        };
        extra.address[0] = 10;
        extra.address[3] = (i + 1) as u8;
        silly::append_unique_endpoint(eps, extra, truncated);
    }
    assert(eps.len == silly::RESOLVER_ENDPOINTS_MAX);
    assert(truncated);
}

fn main() {
    test_options_bounds();
    test_numeric_and_mapped_v6();
    test_host_and_authority_validation();
    test_endpoint_dedup_and_truncation();
}
