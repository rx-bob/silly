namespace silly;

import src.transport.transport;

let PROXY_V1_MAX_LEN: i64 = 107;
let PROXY_V2_HEADER_LEN: i64 = 16;
let PROXY_V2_MAX_LEN: i64 = 2048;
let PROXY_UNIX_ADDR_LEN: i64 = 108;

enum PeerFamily {
    Unspecified,
    Ipv4,
    Ipv6,
    Unix,
}

enum PeerOrigin {
    None,
    OsPeer,
    ProxyV1,
    ProxyV2,
    ProxyLocal,
}

enum ProxyParseStatus {
    NeedMore,
    Complete,
    Invalid,
}

enum ProxyVersion {
    None,
    V1,
    V2,
}

enum ProxyCommand {
    Local,
    Proxy,
}

struct PeerAddress {
    family: PeerFamily = PeerFamily.Unspecified,
    origin: PeerOrigin = PeerOrigin.None,
    port: u16 = 0,
    raw: u8[..108] = [],
    text: u8[..46] = [],
}

struct ProxyParseResult {
    status: ProxyParseStatus = ProxyParseStatus.NeedMore,
    consumed: i64 = 0,
    version: ProxyVersion = ProxyVersion.None,
    command: ProxyCommand = ProxyCommand.Local,
    src: PeerAddress = PeerAddress {
    },
    dst: PeerAddress = PeerAddress {
    },
}

struct EndpointCache {
    socket: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    peer_resolved: bool = false,
    local_resolved: bool = false,
    client_addr: PeerAddress = PeerAddress {
    },
    actual_peer_addr: PeerAddress = PeerAddress {
    },
    dst_addr: PeerAddress = PeerAddress {
    },
}

struct ForwardingEndpoints {
    client_addr: PeerAddress = PeerAddress {
    },
    actual_peer_addr: PeerAddress = PeerAddress {
    },
    dst_addr: PeerAddress = PeerAddress {
    },
}
