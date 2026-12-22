namespace accept_encoding_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn check(value: u8[:], gzip: i32, identity: i32, valid: bool = true) {
    let result = silly::parse_accept_encoding(value);
    assert(result.gzip == gzip);
    assert(result.identity == identity);
    assert(result.valid == valid);
}

fn check_all(
    value: u8[:],
    gzip: i32,
    brotli: i32,
    zstd: i32,
    identity: i32,
    valid: bool = true,
) {
    let result = silly::parse_accept_encoding(value);
    assert(result.gzip == gzip);
    assert(result.brotli == brotli);
    assert(result.zstd == zstd);
    assert(result.identity == identity);
    assert(result.valid == valid);
}

fn::main() {
    accept_encoding_test::check("", 0, 1000);
    accept_encoding_test::check("gzip", 1000, 1000);
    accept_encoding_test::check("GZIP;q=0.25, identity;q=0.8", 250, 800);
    accept_encoding_test::check("gzip;q=0, *;q=1", 0, 1000);
    accept_encoding_test::check("gzip;q=1, *;q=0", 1000, 0);
    accept_encoding_test::check("*;q=0,identity;q=0.5", 0, 500);
    accept_encoding_test::check("gzip;q=1,gzip;q=0", 0, 1000);
    accept_encoding_test::check("gzip;q=0,gzip;q=1", 0, 1000);
    accept_encoding_test::check("deflate;q=1, gzip;q=0.001", 1, 1000);
    accept_encoding_test::check("gzip;q=1.000", 1000, 1000);
    accept_encoding_test::check("gzip;q=0.", 0, 1000);
    for bad in["gzip;q=1.001", "gzip;q=.5", "gzip;q=0.0001", "gzip;q=-1", "gzip;other=x"] {
        accept_encoding_test::check(bad, 0, 1000, false);
    }
    accept_encoding_test::check("identity;q=0,gzip;q=no", 0, 0, false);
    assert(silly::parse_accept_encoding("gzip", false).gzip == 0);

    // Rank 51: br and zstd coverage
    accept_encoding_test::check_all("gzip, br, zstd", 1000, 1000, 1000, 1000);
    accept_encoding_test::check_all("gzip, deflate, br, zstd", 1000, 1000, 1000, 1000);
    accept_encoding_test::check_all("BR;q=0.75, ZSTD;q=0.5", 0, 750, 500, 1000);
    accept_encoding_test::check_all("br;q=1, br;q=0", 0, 0, 0, 1000);
    accept_encoding_test::check_all("zstd;q=0.8, zstd;q=0.2", 0, 0, 200, 1000);
    accept_encoding_test::check_all("br;q=0, *;q=1", 1000, 0, 1000, 1000);
    accept_encoding_test::check_all("*;q=0, zstd;q=0.5", 0, 0, 500, 0);
    accept_encoding_test::check_all("br;q=1.001, zstd", 0, 0, 0, 1000, false);
    let absent = silly::parse_accept_encoding("br, zstd, gzip", false);
    assert(absent.valid);
    assert(absent.brotli == 0);
    assert(absent.zstd == 0);
    assert(absent.gzip == 0);
    assert(absent.identity == 1000);

    print("accept encoding qualities and exclusions passed");
}
