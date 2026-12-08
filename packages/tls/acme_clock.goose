namespace silly_tls;

extern fn acme_clock(chain: const u8[:], times: i64[:], digest: u8[:]) -> i64 = "silly_tls_acme_clock";

extern fn acme_namespace(url: const u8[:], email: const u8[:], output: u8[:]) -> i64 = "silly_tls_acme_namespace";
