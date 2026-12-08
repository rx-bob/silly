namespace silly_tls;

extern fn acme_clock(chain: const u8[:], times: i64[:], digest: u8[:]) -> i64 = "silly_tls_acme_clock";
