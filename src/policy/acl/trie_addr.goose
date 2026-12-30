namespace silly;

import .acl_types;
import .ip_addr;

fn trie_addr_match_u32(trie: CompiledTrieAddr, ip: u32) -> bool {
    if trie.nodes.len == 0 {
        return false;
    }
    var idx: i32 = 0;
    var bit: i64 = 31;
    while idx >= 0 && idx < trie.nodes.len {
        let node = trie.nodes[idx];
        if node.terminal {
            return true;
        }
        if bit < 0 {
            return false;
        }
        let b = (ip >> (bit as u32)) & 1;
        idx = if b == 0 {
            node.child0
        } else {
            node.child1
        };
        bit -= 1;
    }
    return false;
}

fn trie_addr_match_ip(trie: CompiledTrieAddr, text: const u8[:]) -> bool {
    var ip: u32 = 0;
    if !parse_ipv4_or_mapped_u32(text, ip) {
        return false;
    }
    return trie_addr_match_u32(trie, ip);
}

fn read_le_i32(bytes: const u8[:], offset: i64) -> i32 {
    let b0 = bytes[offset] as i64;
    let b1 = (bytes[offset + 1] as i64) << 8;
    let b2 = (bytes[offset + 2] as i64) << 16;
    let b3 = (bytes[offset + 3] as i64) << 24;
    let u = b0 | b1 | b2 | b3;
    return if u >= 2147483648 {
        (u - 4294967296) as i32
    } else {
        u as i32
    };
}

fn trie_addr_match_packed(bytes: const u8[:], offset: i64, node_count: i64, ip: u32) -> bool {
    if node_count <= 0 || offset < 0 || offset + node_count * 9 > bytes.len {
        return false;
    }
    var idx: i32 = 0;
    var bit: i64 = 31;
    while idx >= 0 && idx < node_count {
        let base = offset + (idx as i64) * 9;
        if bytes[base + 8] != 0 {
            return true;
        }
        if bit < 0 {
            return false;
        }
        let b = (ip >> (bit as u32)) & 1;
        let child_off = if b == 0 {
            base
        } else {
            base + 4
        };
        idx = read_le_i32(bytes, child_off);
        bit -= 1;
    }
    return false;
}
