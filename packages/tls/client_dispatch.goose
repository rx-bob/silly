namespace silly_tls;

enum ClientVerify {
    Verify,
    Skip
}

struct ClientDispatch {
    provider: i64 = 0,
    context: i64 = 0
}

extern fn silly_tls_client_context_create(sni_host: const u8[:], ca_file: const u8[:], verify: i64) -> i64;

extern fn silly_tls_client_dispatch() -> i64;

fn create_client_dispatch(sni_host: const u8[:], ca_file: const u8[:],
    verify: ClientVerify = ClientVerify.Verify) -> ClientDispatch {
        let verify_flag = if verify == ClientVerify.Verify {
            1
        } else {
            0
        };
        let ctx = silly_tls_client_context_create(sni_host, ca_file, verify_flag);
        if ctx == 0 {
            return ClientDispatch {
            };
        }
        return ClientDispatch {
            provider: silly_tls_client_dispatch(),
            context: ctx
        };
    }
