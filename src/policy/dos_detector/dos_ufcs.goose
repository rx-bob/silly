namespace silly;

import .dos_table;
import .dos_types;

fn evaluate(table: DosCounterTable&, key: DosClientKey, now_ms: i64, cfg: DosDetectorConfig) -> DosDecision {
    return dos_counting_evaluate(table, key, now_ms, cfg);
}

fn reset(table: DosCounterTable&) {
    dos_counter_table_reset(table);
}
