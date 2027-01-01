namespace silly;

import .dos_types;
import src.policy.acl.acl_types;
import src.policy.acl.client_ip;
import src.policy.acl.ip_addr;
import src.request.request;
import src.server.proxy_protocol.address;
import src.server.proxy_protocol.types;

fn dos_empty_key() -> DosClientKey {
    return DosClientKey {
        kind: DosKeyKind.Empty,
        bytes: [0; 16],
    };
}

fn dos_canonical_key_from_ipv4(ip: u32) -> DosClientKey {
    var out = DosClientKey {
        kind: DosKeyKind.Ipv4,
        bytes: [0; 16],
    };
    out.bytes[10] = 0xff;
    out.bytes[11] = 0xff;
    out.bytes[12] = ((ip >> 24) & 0xff) as u8;
    out.bytes[13] = ((ip >> 16) & 0xff) as u8;
    out.bytes[14] = ((ip >> 8) & 0xff) as u8;
    out.bytes[15] = (ip & 0xff) as u8;
    return out;
}

fn dos_canonical_key_from_ipv6_raw(raw: const u8[:]) -> DosClientKey {
    if raw.len < 16 {
        return dos_empty_key();
    }
    if is_ipv4_mapped_v6_raw(raw) {
        let ip4 = ((raw[12] as u32) << 24)
            | ((raw[13] as u32) << 16)
            | ((raw[14] as u32) << 8)
            | raw[15];
        return dos_canonical_key_from_ipv4(ip4);
    }
    var out = DosClientKey {
        kind: DosKeyKind.Ipv6,
        bytes: [0; 16],
    };
    for i in 16 {
        out.bytes[i] = raw[i];
    }
    return out;
}

fn dos_canonical_key_from_text(text: const u8[:]) -> DosClientKey {
    if text.len == 0 {
        return dos_empty_key();
    }
    var ip4: u32 = 0;
    if parse_ipv4_or_mapped_u32(text, ip4) {
        return dos_canonical_key_from_ipv4(ip4);
    }
    var inner = text;
    if inner.len >= 2 && inner[0] == '[' && inner[inner.len - 1] == ']' {
        inner = inner[1..inner.len - 1];
    }
    var raw: u8[16] = [0; 16];
    if parse_ipv6_bytes(inner, raw) {
        return dos_canonical_key_from_ipv6_raw(raw);
    }
    return dos_empty_key();
}

fn dos_canonical_key_from_peer(addr: PeerAddress) -> DosClientKey {
    if addr.family == PeerFamily.Unspecified || addr.origin == PeerOrigin.None {
        return dos_empty_key();
    }
    if addr.family == PeerFamily.Ipv4 {
        var ip4: u32 = 0;
        if peer_address_to_ipv4(addr, ip4) {
            return dos_canonical_key_from_ipv4(ip4);
        }
        return dos_empty_key();
    }
    if addr.family == PeerFamily.Ipv6 {
        return dos_canonical_key_from_ipv6_raw(addr.raw);
    }
    if addr.family == PeerFamily.Unix {
        var out = DosClientKey {
            kind: DosKeyKind.Unix,
            bytes: [0; 16],
        };
        let n = if addr.raw.len > 16 {
            16
        } else {
            addr.raw.len
        };
        for i in n {
            out.bytes[i] = addr.raw[i];
        }
        return out;
    }
    return dos_empty_key();
}

fn dos_canonical_key_from_resolved(resolved: ResolvedClientIp, direct: PeerAddress) -> DosClientKey {
    if !resolved.valid {
        return dos_empty_key();
    }
    if resolved.has_ipv4 {
        return dos_canonical_key_from_ipv4(resolved.ipv4);
    }
    if resolved.family == PeerFamily.Unix {
        return dos_canonical_key_from_peer(direct);
    }
    if resolved.family == PeerFamily.Ipv6 {
        if resolved.source == ClientIpSource.DirectPeer || resolved.source == ClientIpSource.ProxyProtocol {
            return dos_canonical_key_from_peer(direct);
        }
        return dos_canonical_key_from_text(resolved.text);
    }
    return dos_empty_key();
}

fn dos_resolve_client_key(
    request: Request,
    direct: PeerAddress,
    forwarded: bool,
    trusted: CompiledTrieAddr
) -> DosClientKey {
    let mode = if forwarded {
        AclAddrSource.Forwarded
    } else {
        AclAddrSource.Direct
    };
    let resolved = resolve_client_ip_from_endpoints(request, direct, mode, trusted);
    return dos_canonical_key_from_resolved(resolved, direct);
}

fn dos_key_eq(a: DosClientKey, b: DosClientKey) -> bool {
    if a.kind != b.kind {
        return false;
    }
    for i in 16 {
        if a.bytes[i] != b.bytes[i] {
            return false;
        }
    }
    return true;
}

fn dos_mix64(x: u64) -> u64 {
    var z = x;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn dos_bytes_to_u64(b: const u8[:], offset: i64) -> u64 {
    var v: u64 = 0;
    for i in 8 {
        v = (v << 8) | b[offset + i];
    }
    return v;
}

fn dos_key_kind_u64(kind: DosKeyKind) -> u64 {
    if kind == DosKeyKind.Ipv4 {
        return 1;
    }
    if kind == DosKeyKind.Ipv6 {
        return 2;
    }
    if kind == DosKeyKind.Unix {
        return 3;
    }
    return 0;
}

fn dos_hash_key(key: DosClientKey, seed: u64) -> u64 {
    let hi = dos_bytes_to_u64(key.bytes, 0);
    let lo = dos_bytes_to_u64(key.bytes, 8);
    var h = dos_mix64(seed ^ dos_key_kind_u64(key.kind));
    h = dos_mix64(h ^ hi);
    return dos_mix64(h ^ lo);
}

fn dos_worker_seed() -> u64 {
    let clock = silly_transport::monotonic_ms();
    let ms = if clock.status == silly_transport::IoStatus.Ready {
        clock.count as u64
    } else {
        1 as u64
    };
    return dos_mix64(ms ^ 0x9e3779b97f4a7c15);
}
