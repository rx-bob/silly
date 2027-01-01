namespace silly;

const DOS_I64_MAX: i64 = 9223372036854775807;

fn dos_saturating_add_i64(a: i64, b: i64) -> i64 {
    if b > 0 && a > DOS_I64_MAX - b {
        return DOS_I64_MAX;
    }
    if b < 0 {
        let min_val: i64 = -DOS_I64_MAX - 1;
        if a < min_val - b {
            return min_val;
        }
    }
    return a + b;
}

fn dos_elapsed_ms(now_ms: i64, since_ms: i64) -> i64 {
    if now_ms <= since_ms {
        return 0;
    }
    if since_ms < 0 && now_ms > DOS_I64_MAX + since_ms {
        return DOS_I64_MAX;
    }
    return now_ms - since_ms;
}

fn dos_empty_slot() -> DosSlot {
    return DosSlot {
        key: dos_empty_key(),
        hash: 0,
        count: 0,
        window_start_ms: 0,
        ban_until_ms: 0,
        last_seen_ms: 0,
        occupied: false,
    };
}

fn dos_table_meta_init(cache_size: i64, seed: u64) -> DosTableMeta {
    if cache_size <= 0 {
        return DosTableMeta {
            num_sets: 0,
            ways: DOS_SET_WAYS,
            total_slots: 0,
            seed: seed,
        };
    }
    let num_sets = (cache_size + DOS_SET_WAYS - 1) / DOS_SET_WAYS;
    return DosTableMeta {
        num_sets: num_sets,
        ways: DOS_SET_WAYS,
        total_slots: cache_size,
        seed: seed,
    };
}

fn dos_counter_table_init(cfg: DosDetectorConfig, seed: u64, slots: DosSlot[:]) -> DosCounterTable {
    let meta = dos_table_meta_init(cfg.cache_size, seed);
    var i: i64 = 0;
    while i < meta.total_slots && i < slots.len {
        slots[i] = dos_empty_slot();
        i = i + 1;
    }
    return DosCounterTable {
        meta: meta,
        slots: slots,
    };
}

fn dos_counter_table_reset(table: DosCounterTable&) {
    var i: i64 = 0;
    while i < table.slots.len {
        table.slots[i] = dos_empty_slot();
        i = i + 1;
    }
}

fn dos_slot_tier(slot: DosSlot, now_ms: i64, period_ms: i64) -> i64 {
    if slot.ban_until_ms > 0 {
        if now_ms >= slot.ban_until_ms {
            return 1;
        }
        return 3;
    }
    if dos_elapsed_ms(now_ms, slot.window_start_ms) >= period_ms {
        return 1;
    }
    return 2;
}

fn dos_is_better_victim(
    cand: DosSlot,
    cand_tier: i64,
    best: DosSlot,
    best_tier: i64,
) -> bool {
    if cand_tier < best_tier {
        return true;
    }
    if cand_tier > best_tier {
        return false;
    }
    if cand_tier == 3 {
        if cand.ban_until_ms < best.ban_until_ms {
            return true;
        }
        if cand.ban_until_ms > best.ban_until_ms {
            return false;
        }
    }
    return cand.last_seen_ms < best.last_seen_ms;
}

fn dos_select_slot(
    slots: DosSlot[:],
    set_start: i64,
    set_end: i64,
    key: DosClientKey,
    now_ms: i64,
    period_ms: i64,
) -> i64 {
    var empty_idx: i64 = -1;
    var victim_idx: i64 = set_start;
    var victim_tier: i64 = 4;

    var i: i64 = set_start;
    while i < set_end {
        let slot = slots[i];
        if !slot.occupied {
            if empty_idx < 0 {
                empty_idx = i;
            }
        } else {
            if dos_key_eq(slot.key, key) {
                return i;
            }
            let tier = dos_slot_tier(slot, now_ms, period_ms);
            if victim_tier == 4 || dos_is_better_victim(slot, tier, slots[victim_idx], victim_tier) {
                victim_idx = i;
                victim_tier = tier;
            }
        }
        i = i + 1;
    }

    if empty_idx >= 0 {
        return empty_idx;
    }
    return victim_idx;
}

fn dos_allow_decision() -> DosDecision {
    return DosDecision {
        outcome: DosOutcome.Allow,
        status_code: 0,
        retry_after_ms: 0,
    };
}

fn dos_evaluate_hit(
    slots: DosSlot[:],
    idx: i64,
    now_ms: i64,
    cfg: DosDetectorConfig,
) -> DosDecision {
    let slot = slots[idx];
    slots[idx].last_seen_ms = now_ms;

    if slot.ban_until_ms > 0 {
        if now_ms < slot.ban_until_ms {
            return DosDecision {
                outcome: DosOutcome.Ban,
                status_code: cfg.status_code,
                retry_after_ms: dos_elapsed_ms(slot.ban_until_ms, now_ms),
            };
        }
        slots[idx].ban_until_ms = 0;
        slots[idx].count = 1;
        slots[idx].window_start_ms = now_ms;
        return dos_allow_decision();
    }

    let elapsed = dos_elapsed_ms(now_ms, slot.window_start_ms);
    if elapsed >= cfg.period_ms {
        slots[idx].count = 1;
        slots[idx].window_start_ms = now_ms;
        return dos_allow_decision();
    }

    if slot.count < cfg.threshold {
        slots[idx].count = slot.count + 1;
        return dos_allow_decision();
    }

    slots[idx].count = cfg.threshold + 1;
    if cfg.ban_period_ms > 0 {
        slots[idx].ban_until_ms = dos_saturating_add_i64(now_ms, cfg.ban_period_ms);
        return DosDecision {
            outcome: DosOutcome.Ban,
            status_code: cfg.status_code,
            retry_after_ms: cfg.ban_period_ms,
        };
    }

    return DosDecision {
        outcome: DosOutcome.Deny,
        status_code: cfg.status_code,
        retry_after_ms: cfg.period_ms - elapsed,
    };
}

fn dos_counting_evaluate_raw(
    meta: DosTableMeta&,
    slots: DosSlot[:],
    key: DosClientKey,
    now_ms: i64,
    cfg: DosDetectorConfig,
) -> DosDecision {
    if meta.num_sets <= 0 || meta.total_slots <= 0 || slots.len < meta.total_slots {
        return dos_allow_decision();
    }

    let hash = dos_hash_key(key, meta.seed);
    let set_idx = (hash % (meta.num_sets as u64)) as i64;
    let set_start = set_idx * DOS_SET_WAYS;
    var set_end = set_start + DOS_SET_WAYS;
    if set_end > meta.total_slots {
        set_end = meta.total_slots;
    }

    let idx = dos_select_slot(slots, set_start, set_end, key, now_ms, cfg.period_ms);
    let slot = slots[idx];

    if !slot.occupied || !dos_key_eq(slot.key, key) {
        slots[idx] = DosSlot {
            key: key,
            hash: hash,
            count: 1,
            window_start_ms: now_ms,
            ban_until_ms: 0,
            last_seen_ms: now_ms,
            occupied: true,
        };
        return dos_allow_decision();
    }

    return dos_evaluate_hit(slots, idx, now_ms, cfg);
}

fn dos_counting_evaluate(
    table: DosCounterTable&,
    key: DosClientKey,
    now_ms: i64,
    cfg: DosDetectorConfig,
) -> DosDecision {
    return dos_counting_evaluate_raw(table.meta, table.slots, key, now_ms, cfg);
}
