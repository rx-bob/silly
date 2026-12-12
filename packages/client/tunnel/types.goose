namespace silly_client;

import types;

struct TunnelTarget {
    is_tls: bool = false,
    is_unix: bool = false,
    is_ws: bool = false,
    port: i32 = 80,
    host: u8[..256] = [],
    unix_path: u8[..256] = [],
    path: u8[..2048] = [],
    authority: u8[..300] = [],
}

struct TunnelLeaseState {
    epoch: i64 = 0,
    pool_id: i64 = 0,
    fields: i64[5] = [-1, 0, 0, 0, 0],
}

struct TunnelDialResult {
    ok: bool = false,
    error: ClientError = ClientError.None,
    descriptor: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    tls_provider: i64 = 0,
    tls_context: i64 = 0,
    tls_session: i64 = 0,
    target: TunnelTarget = TunnelTarget {
    },
}

struct TunnelHandshakeResult {
    ok: bool = false,
    is_tunnel: bool = false,
    status: i32 = 0,
    reason: u8[..128] = [],
    fields: silly::HeaderField[..128] = [],
    header_bytes: u8[..16384] = [],
    body: u8[..32768] = [],
    error: ClientError = ClientError.None,
}
