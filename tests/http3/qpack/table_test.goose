namespace qpack_table_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn test_fifo_evict_and_capacity_shrink() {
    var t = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(t, 128);
    assert(t.entries.len == 0);
    assert(t.bytes.len == 0);
    assert(!http3_qpack::qpack_table_insert(t, "a", "1", false));
    assert(t.entries.len == 0);
    assert(t.bytes.len == 0);

    assert(!http3_qpack::qpack_table_set_capacity(t, 129, false));
    assert(t.capacity == 0);

    assert(http3_qpack::qpack_table_set_capacity(t, 100, false));
    assert(http3_qpack::qpack_table_insert(t, "name1", "val1", false));
    assert(t.used_bytes == 41);
    assert(t.insert_count == 1);

    assert(http3_qpack::qpack_table_insert(t, "name2", "val2", false));
    assert(t.used_bytes == 82);
    assert(t.insert_count == 2);

    assert(http3_qpack::qpack_table_insert(t, "name3", "val3", false));
    assert(t.dropped_count == 1);
    assert(t.insert_count == 3);
    assert(t.used_bytes == 82);

    assert(http3_qpack::qpack_table_set_capacity(t, 45, false));
    assert(t.capacity == 45);
    assert(t.dropped_count == 2);
    assert(t.used_bytes == 41);
    assert(t.bytes.len <= 2 * t.capacity + 4096);
}

fn test_duplicate_under_eviction_and_invalid_rel() {
    var t = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(t, 100);
    assert(http3_qpack::qpack_table_set_capacity(t, 80, false));
    assert(!http3_qpack::qpack_table_duplicate(t, 0, false));

    assert(http3_qpack::qpack_table_insert(t, "k1", "v1", false));
    assert(http3_qpack::qpack_table_insert(t, "k2", "v2", false));
    assert(t.used_bytes == 72);

    assert(http3_qpack::qpack_table_duplicate(t, 1, false));
    assert(t.dropped_count == 1);
    assert(t.insert_count == 3);
    assert(t.used_bytes == 72);

    var entry = http3_qpack::QpackDynEntry {
        ..
    };
    assert(http3_qpack::qpack_table_get_abs(t, 2, entry));
    assert(entry.name_len == 2);
    assert(entry.val_len == 2);
    assert(t.bytes[entry.name_off] == 'k');
    assert(t.bytes[entry.name_off + 1] == '1');
    assert(!http3_qpack::qpack_table_duplicate(t, 2, false));
}

fn test_ref_count_eviction_protection() {
    var t = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(t, 100);
    assert(http3_qpack::qpack_table_set_capacity(t, 80, true));
    assert(http3_qpack::qpack_table_insert(t, "a1", "b1", true));
    assert(http3_qpack::qpack_table_insert(t, "a2", "b2", true));
    t.entries[0].ref_count = 1;

    assert(!http3_qpack::qpack_table_insert(t, "a3", "b3", true));
    assert(t.insert_count == 2);
    assert(t.dropped_count == 0);
    assert(!http3_qpack::qpack_table_set_capacity(t, 40, true));
    assert(t.capacity == 80);

    t.entries[0].ref_count = 0;
    assert(http3_qpack::qpack_table_insert(t, "a3", "b3", true));
    assert(t.insert_count == 3);
    assert(t.dropped_count == 1);
}

fn test_index_boundaries() {
    var t = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(t, 100);
    assert(http3_qpack::qpack_table_set_capacity(t, 80, false));
    assert(http3_qpack::qpack_table_insert(t, "h1", "1", false));
    assert(http3_qpack::qpack_table_insert(t, "h2", "2", false));
    assert(http3_qpack::qpack_table_insert(t, "h3", "3", false));
    assert(t.dropped_count == 1);

    var entry = http3_qpack::QpackDynEntry {
        ..
    };
    assert(!http3_qpack::qpack_table_get_abs(t, 0, entry));
    assert(!http3_qpack::qpack_table_get_abs(t, 3, entry));
    assert(http3_qpack::qpack_table_get_abs(t, 1, entry));

    assert(http3_qpack::qpack_table_rel_to_abs_encoder(t, 0) == 2);
    assert(http3_qpack::qpack_table_rel_to_abs_encoder(t, 1) == 1);
    assert(http3_qpack::qpack_table_rel_to_abs_encoder(t, 2) == -1);
    assert(http3_qpack::qpack_table_rel_to_abs_section(2, 0) == 1);
    assert(http3_qpack::qpack_table_rel_to_abs_section(2, 2) == -1);
    assert(http3_qpack::qpack_table_post_base_to_abs(2, 1) == 3);
}

fn::main() {
    qpack_table_test::test_fifo_evict_and_capacity_shrink();
    qpack_table_test::test_duplicate_under_eviction_and_invalid_rel();
    qpack_table_test::test_ref_count_eviction_protection();
    qpack_table_test::test_index_boundaries();
}
