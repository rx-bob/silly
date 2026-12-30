namespace silly;

enum AclError {
    None,
    InvalidCidr,
    InvalidRule,
    InvalidAction,
    InvalidStatus,
    InvalidHeader,
    InvalidPath,
    InvalidMethod,
    InvalidLocation,
    TrieLimit,
    RuleLimit,
    PredicateLimit,
    StorageLimit,
}

struct Ipv4Cidr {
    network: u32 = 0,
    prefix_len: u8 = 0,
}

struct TrieAddrNode {
    child0: i32 = -1,
    child1: i32 = -1,
    terminal: bool = false,
}

const TRIE_ADDR_NODES_MAX: i64 = 16384;
const EMPTY_TRIE_ADDR_NODES: TrieAddrNode[0] = [];

struct CompiledTrieAddr {
    nodes: const TrieAddrNode[:] = EMPTY_TRIE_ADDR_NODES,
}

struct TrieAddr {
    entry_count: i64 = 0,
    nodes_max: i64 = TRIE_ADDR_NODES_MAX,
    nodes: TrieAddrNode[>..] = [],
}
