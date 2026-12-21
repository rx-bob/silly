import quill from "../../../vendors/quill";
import silly from "../../..";

fn assert_slice_eq(actual: const u8[:], expected: const u8[:]) {
    assert(actual.len == expected.len);
    var idx: i64 = 0;
    while idx < actual.len {
        assert(actual[idx] == expected[idx]);
        idx = idx + 1;
    }
}

fn main() {
    var buf: u8[64] = [0; 64];
    let epoch_us: i64 = 1700000000123456;

    var n: i64 = silly::format_wall_time_into(epoch_us, "sec", buf);
    assert(n == 10);
    assert_slice_eq(buf[0..n], "1700000000");

    n = silly::format_wall_time_into(epoch_us, "msec", buf);
    assert(n == 13);
    assert_slice_eq(buf[0..n], "1700000000123");

    n = silly::format_wall_time_into(epoch_us, "usec", buf);
    assert(n == 16);
    assert_slice_eq(buf[0..n], "1700000000123456");

    n = silly::format_wall_time_into(epoch_us, "msec_frac", buf);
    assert(n == 3);
    assert_slice_eq(buf[0..n], "123");

    n = silly::format_wall_time_into(epoch_us, "usec_frac", buf);
    assert(n == 6);
    assert_slice_eq(buf[0..n], "123456");

    let leading_zero_us: i64 = 1700000000000005;
    n = silly::format_wall_time_into(leading_zero_us, "msec_frac", buf);
    assert(n == 3);
    assert_slice_eq(buf[0..n], "000");

    n = silly::format_wall_time_into(leading_zero_us, "usec_frac", buf);
    assert(n == 6);
    assert_slice_eq(buf[0..n], "000005");

    n = silly::format_duration_us_into(1234567, buf);
    assert(n == 8);
    assert_slice_eq(buf[0..n], "1.234567");

    n = silly::format_duration_us_into(5, buf);
    assert(n == 8);
    assert_slice_eq(buf[0..n], "0.000005");

    n = silly::format_duration_us_into(0, buf);
    assert(n == 8);
    assert_slice_eq(buf[0..n], "0.000000");

    assert(silly::format_duration_us_into(-1, buf) == -1);

    n = silly::format_wall_time_into(epoch_us, "%Y", buf);
    assert(n == 4);
    assert_slice_eq(buf[0..n], "2023");

    n = silly::format_wall_time_into(epoch_us, "%Y-%m-%dT%H:%M:%S", buf);
    assert(n == 19);

    assert(silly_transport::access_wall_us() > 1700000000000000);

    var cc_buf: u8[32] = [0; 32];
    var stats: i64[1] = [42];
    let cc_len: i64 = silly_transport::access_tcp_info(-1, cc_buf, stats);
    assert(cc_len == 0);
    assert(stats[0] == -1);
}
