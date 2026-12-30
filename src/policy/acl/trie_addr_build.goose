namespace silly;

import .acl_types;
import .ip_addr;

fn trie_addr_clear(trie: TrieAddr&) {
    trie.nodes = [];
    trie.entry_count = 0;
}

fn trie_addr_view(trie: TrieAddr&) -> CompiledTrieAddr {
    return CompiledTrieAddr {
        nodes: trie.nodes,
    };
}

fn trie_addr_rollback(trie: TrieAddr&, saved_len: i64) {
    while trie.nodes.len > saved_len {
        let _ = trie.nodes.pop();
    }
}

fn trie_addr_add_cidr(trie: TrieAddr&, cidr: Ipv4Cidr) -> AclError {
    if cidr.prefix_len > 32 {
        return AclError.InvalidCidr;
    }
    let saved_len = trie.nodes.len;
    if trie.nodes.len == 0 {
        if trie.nodes_max < 1 {
            return AclError.TrieLimit;
        }
        trie.nodes.push(TrieAddrNode {
        });
    }
    var idx: i32 = 0;
    var bit: i64 = 31;
    var first_branch_idx: i32 = -1;
    var first_branch_bit: u32 = 0;
    let steps = cidr.prefix_len as i64;
    for _ in steps {
        let b = (cidr.network >> (bit as u32)) & 1;
        let child = if b == 0 {
            trie.nodes[idx].child0
        } else {
            trie.nodes[idx].child1
        };
        if child < 0 {
            if trie.nodes.len >= trie.nodes_max {
                trie_addr_rollback(trie, saved_len);
                if first_branch_idx >= 0 {
                    if first_branch_bit == 0 {
                        trie.nodes[first_branch_idx].child0 = -1;
                    } else {
                        trie.nodes[first_branch_idx].child1 = -1;
                    }
                }
                return AclError.TrieLimit;
            }
            if idx < saved_len && first_branch_idx < 0 {
                first_branch_idx = idx;
                first_branch_bit = b;
            }
            let new_idx = trie.nodes.len as i32;
            trie.nodes.push(TrieAddrNode {
            });
            if b == 0 {
                trie.nodes[idx].child0 = new_idx;
            } else {
                trie.nodes[idx].child1 = new_idx;
            }
            idx = new_idx;
        } else {
            idx = child;
        }
        bit -= 1;
    }
    trie.nodes[idx].terminal = true;
    trie.entry_count += 1;
    return AclError.None;
}

fn trie_addr_add(trie: TrieAddr&, text: const u8[:]) -> AclError {
    var cidr = Ipv4Cidr {
    };
    if !parse_ipv4_cidr(text, cidr) {
        return AclError.InvalidCidr;
    }
    return trie_addr_add_cidr(trie, cidr);
}

fn trie_addr_add_many(trie: TrieAddr&, texts: const u8[:][:]) -> AclError {
    var saved_nodes: TrieAddrNode[>..] = [];
    for i in trie.nodes.len {
        saved_nodes.push(trie.nodes[i]);
    }
    let saved_entries = trie.entry_count;
    for i in texts.len {
        let err = trie_addr_add(trie, texts[i]);
        if err != AclError.None {
            trie.nodes = copy(saved_nodes);
            trie.entry_count = saved_entries;
            return err;
        }
    }
    return AclError.None;
}
