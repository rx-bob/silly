namespace header_rewrite_fixture_args;

import std;

fn parse_port(value: u8[:]) -> i32 {
    assert(value.len > 0);
    assert(value.len <= 5);
    var port: i32 = 0;
    for digit in value {
        assert(digit >= '0');
        assert(digit <= '9');
        port = port * 10 + (digit - '0');
    }
    assert(port > 0);
    assert(port < 65536);
    return port;
}
