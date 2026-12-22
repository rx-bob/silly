namespace silly;

enum IndexError {
    None,
    InvalidName,
    DuplicateName,
    EntryLimit,
    PathLimit,
}

const INDEX_ENTRIES_MAX: i64 = 64;
const INDEX_NAME_BYTES_MAX: i64 = 255;

struct IndexEntry {
    name: u8[..255] = []
}

struct IndexList {
    limits_max: i64 = INDEX_ENTRIES_MAX,
    entries: IndexEntry[>..] = []
}

struct CompiledIndexList {
    entries: IndexEntry[..64] = []
}

const EMPTY_INDEX_ENTRIES: const IndexEntry[0] = [];

const EMPTY_COMPILED_INDEX_LIST: CompiledIndexList = CompiledIndexList {
    entries: []
};

const DEFAULT_INDEX_ENTRIES: const IndexEntry[3] = [
    IndexEntry {
        name: "index.html"
    },
    IndexEntry {
        name: "index.htm"
    },
    IndexEntry {
        name: "index.txt"
    },
];

const DEFAULT_COMPILED_INDEX_LIST: CompiledIndexList = CompiledIndexList {
    entries: [
        IndexEntry {
            name: "index.html"
        },
        IndexEntry {
            name: "index.htm"
        },
        IndexEntry {
            name: "index.txt"
        },
    ]
};
