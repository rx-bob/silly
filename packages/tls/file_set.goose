namespace silly_tls;

extern fn silly_tls_ticket_file_set_new() -> i64;

extern fn silly_tls_ticket_file_set_add(handle: i64, name: const u8[:], material: const u8[:],
    not_before_ms: i64, not_after_exclusive_ms: i64) -> i64;

extern fn silly_tls_ticket_file_set_free(handle: i64);
