import quill from "../../../vendors/quill";
import silly from "../../..";

fn make_cfg(period_ms: i64, threshold: i64, ban_period_ms: i64, cache_size: i64) -> silly::DosDetectorConfig {
    return silly::DosDetectorConfig {
        period_ms: period_ms,
        threshold: threshold,
        ban_period_ms: ban_period_ms,
        cache_size: cache_size,
        forwarded: false,
        status_code: 429,
        headers: [],
        body: [],
    };
}

fn make_ip_key(a: u8, b: u8, c: u8, d: u8) -> silly::DosClientKey {
    let ip: u32 = ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | d;
    return silly::dos_canonical_key_from_ipv4(ip);
}

fn test_threshold_and_ban_expiry() {
    let cfg = make_cfg(1000, 3, 5000, 16);
    var backing: silly::DosSlot[..16] = [];
    while backing.len < 16 {
        backing.push(silly::dos_empty_slot());
    }
    var table = silly::dos_counter_table_init(cfg, 0x1234, backing[..]);
    let key = make_ip_key(10, 0, 0, 1);

    let d1 = silly::dos_counting_evaluate(table, key, 1000, cfg);
    assert(d1.outcome == silly::DosOutcome.Allow);
    let d2 = silly::dos_counting_evaluate(table, key, 1200, cfg);
    assert(d2.outcome == silly::DosOutcome.Allow);
    let d3 = silly::dos_counting_evaluate(table, key, 1400, cfg);
    assert(d3.outcome == silly::DosOutcome.Allow);

    let d4 = silly::dos_counting_evaluate(table, key, 1500, cfg);
    assert(d4.outcome == silly::DosOutcome.Ban);
    assert(d4.status_code == 429);
    assert(d4.retry_after_ms == 5000);

    let d5 = silly::dos_counting_evaluate(table, key, 1500, cfg);
    assert(d5.outcome == silly::DosOutcome.Ban);
    assert(d5.retry_after_ms == 5000);

    let d6 = silly::dos_counting_evaluate(table, key, 1400, cfg);
    assert(d6.outcome == silly::DosOutcome.Ban);
    assert(d6.retry_after_ms == 5100);

    let d7 = silly::dos_counting_evaluate(table, key, 6499, cfg);
    assert(d7.outcome == silly::DosOutcome.Ban);
    assert(d7.retry_after_ms == 1);

    let d8 = silly::dos_counting_evaluate(table, key, 6500, cfg);
    assert(d8.outcome == silly::DosOutcome.Allow);

    let d9 = silly::dos_counting_evaluate(table, key, 6600, cfg);
    assert(d9.outcome == silly::DosOutcome.Allow);
}

fn test_window_decay_and_ban_zero() {
    let cfg = make_cfg(1000, 2, 0, 16);
    var backing: silly::DosSlot[..16] = [];
    while backing.len < 16 {
        backing.push(silly::dos_empty_slot());
    }
    var table = silly::dos_counter_table_init(cfg, 0x5678, backing[..]);
    let key = make_ip_key(10, 0, 0, 2);

    assert(silly::dos_counting_evaluate(table, key, 1000, cfg).outcome == silly::DosOutcome.Allow);
    assert(silly::dos_counting_evaluate(table, key, 1500, cfg).outcome == silly::DosOutcome.Allow);

    let d3 = silly::dos_counting_evaluate(table, key, 1600, cfg);
    assert(d3.outcome == silly::DosOutcome.Deny);
    assert(d3.status_code == 429);
    assert(d3.retry_after_ms == 400);

    assert(silly::dos_counting_evaluate(table, key, 1999, cfg).outcome == silly::DosOutcome.Deny);
    assert(silly::dos_counting_evaluate(table, key, 2000, cfg).outcome == silly::DosOutcome.Allow);
    assert(silly::dos_counting_evaluate(table, key, 2100, cfg).outcome == silly::DosOutcome.Allow);
    assert(silly::dos_counting_evaluate(table, key, 3100, cfg).outcome == silly::DosOutcome.Allow);
    assert(silly::dos_counting_evaluate(table, key, 3200, cfg).outcome == silly::DosOutcome.Allow);
}

fn test_i64_saturation() {
    let max_i64: i64 = 9223372036854775807;
    assert(silly::dos_saturating_add_i64(max_i64 - 10, 50) == max_i64);
    assert(silly::dos_elapsed_ms(100, 200) == 0);
    assert(silly::dos_elapsed_ms(100, 100) == 0);

    let cfg = make_cfg(1000, 1, 5000, 8);
    var backing: silly::DosSlot[..8] = [];
    while backing.len < 8 {
        backing.push(silly::dos_empty_slot());
    }
    var table = silly::dos_counter_table_init(cfg, 0x9999, backing[..]);
    let key = make_ip_key(10, 0, 0, 3);
    assert(silly::dos_counting_evaluate(table, key, max_i64 - 100, cfg).outcome == silly::DosOutcome.Allow);
    let d2 = silly::dos_counting_evaluate(table, key, max_i64 - 50, cfg);
    assert(d2.outcome == silly::DosOutcome.Ban);
}

fn test_active_ban_preservation_under_churn() {
    let cfg = make_cfg(10000, 1, 60000, 4);
    var backing: silly::DosSlot[..4] = [];
    while backing.len < 4 {
        backing.push(silly::dos_empty_slot());
    }
    var table = silly::dos_counter_table_init(cfg, 0xabcd, backing[..]);
    let banned_key = make_ip_key(192, 168, 1, 1);

    assert(silly::dos_counting_evaluate(table, banned_key, 1000, cfg).outcome == silly::DosOutcome.Allow);
    assert(silly::dos_counting_evaluate(table, banned_key, 1001, cfg).outcome == silly::DosOutcome.Ban);

    var i: i64 = 1;
    while i <= 100 {
        let churn_key = make_ip_key(172, 16, (i / 256) as u8, (i % 256) as u8);
        assert(silly::dos_counting_evaluate(table, churn_key, 2000 + i, cfg).outcome == silly::DosOutcome.Allow);
        i = i + 1;
    }

    let check = silly::dos_counting_evaluate(table, banned_key, 3000, cfg);
    assert(check.outcome == silly::DosOutcome.Ban);
}

fn test_all_banned_earliest_expiry_eviction() {
    let cfg = make_cfg(10000, 1, 5000, 4);
    var backing: silly::DosSlot[..4] = [];
    while backing.len < 4 {
        backing.push(silly::dos_empty_slot());
    }
    var table = silly::dos_counter_table_init(cfg, 0xef01, backing[..]);

    let k1 = make_ip_key(10, 1, 0, 1);
    let k2 = make_ip_key(10, 1, 0, 2);
    let k3 = make_ip_key(10, 1, 0, 3);
    let k4 = make_ip_key(10, 1, 0, 4);
    let k5 = make_ip_key(10, 1, 0, 5);

    assert(silly::dos_counting_evaluate(table, k1, 1000, cfg).outcome == silly::DosOutcome.Allow);
    assert(silly::dos_counting_evaluate(table, k1, 1001, cfg).outcome == silly::DosOutcome.Ban);

    assert(silly::dos_counting_evaluate(table, k2, 1100, cfg).outcome == silly::DosOutcome.Allow);
    assert(silly::dos_counting_evaluate(table, k2, 1101, cfg).outcome == silly::DosOutcome.Ban);

    assert(silly::dos_counting_evaluate(table, k3, 1200, cfg).outcome == silly::DosOutcome.Allow);
    assert(silly::dos_counting_evaluate(table, k3, 1201, cfg).outcome == silly::DosOutcome.Ban);

    assert(silly::dos_counting_evaluate(table, k4, 1300, cfg).outcome == silly::DosOutcome.Allow);
    assert(silly::dos_counting_evaluate(table, k4, 1301, cfg).outcome == silly::DosOutcome.Ban);

    assert(silly::dos_counting_evaluate(table, k5, 1400, cfg).outcome == silly::DosOutcome.Allow);

    assert(silly::dos_counting_evaluate(table, k2, 1500, cfg).outcome == silly::DosOutcome.Ban);
    assert(silly::dos_counting_evaluate(table, k3, 1500, cfg).outcome == silly::DosOutcome.Ban);
    assert(silly::dos_counting_evaluate(table, k4, 1500, cfg).outcome == silly::DosOutcome.Ban);
    assert(silly::dos_counting_evaluate(table, k1, 1500, cfg).outcome == silly::DosOutcome.Allow);
}

fn test_multi_set_isolation_and_reset() {
    let cfg = make_cfg(1000, 1, 5000, 128);
    var backing: silly::DosSlot[..128] = [];
    while backing.len < 128 {
        backing.push(silly::dos_empty_slot());
    }
    var table = silly::dos_counter_table_init(cfg, 0x4242, backing[..]);
    assert(table.meta.num_sets == 16);

    let k1 = make_ip_key(10, 2, 0, 1);
    assert(silly::dos_counting_evaluate(table, k1, 100, cfg).outcome == silly::DosOutcome.Allow);
    assert(silly::dos_counting_evaluate(table, k1, 101, cfg).outcome == silly::DosOutcome.Ban);

    silly::dos_counter_table_reset(table);
    assert(silly::dos_counting_evaluate(table, k1, 200, cfg).outcome == silly::DosOutcome.Allow);
}

fn main() {
    test_threshold_and_ban_expiry();
    test_window_decay_and_ban_zero();
    test_i64_saturation();
    test_active_ban_preservation_under_churn();
    test_all_banned_earliest_expiry_eviction();
    test_multi_set_isolation_and_reset();
    print("dos_table_test passed\n");
}
