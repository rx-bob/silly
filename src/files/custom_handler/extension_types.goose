namespace silly;

const EXTENSION_SUFFIX_BYTES_MAX: i64 = 256;
const EXTENSION_MEDIA_BYTES_MAX: i64 = 480;
const EXTENSION_ENTRIES_MAX: i64 = 128;
const EXTENSION_ENV_RULES_MAX: i64 = 2048;
const EXTENSION_ENV_BYTES_MAX: i64 = 65536;

enum ExtensionHandlerKind {
    None,
    StaticMedia,
    Dynamic,
}

enum ExtensionHandlerError {
    Ok,
    InvalidSelector,
    InvalidMedia,
    InvalidEnv,
    TooManyEntries,
    TooManyEnvRules,
    EnvBytesOverflow,
}

struct ExtensionEnvRule {
    unset: bool,
    name_off: i64,
    name_len: i64,
    val_off: i64,
    val_len: i64,
}

struct ExtensionHandlerEntry {
    suffix: u8[..256],
    kind: ExtensionHandlerKind,
    media: u8[..480],
    handler_id: i64,
    env_start: i64,
    env_count: i64,
}

struct ExtensionHandlerMap {
    entries: ExtensionHandlerEntry[..128],
    env_rules: ExtensionEnvRule[..2048],
    env_bytes: u8[..65536],
}

const EMPTY_EXTENSION_HANDLER_ENTRIES: const ExtensionHandlerEntry[0] = [];
const EMPTY_EXTENSION_ENV_RULES: const ExtensionEnvRule[0] = [];
const EMPTY_EXTENSION_ENV_BYTES: const u8[0] = [];

struct CompiledExtensionMap {
    entries: const ExtensionHandlerEntry[:] = EMPTY_EXTENSION_HANDLER_ENTRIES,
    env_rules: const ExtensionEnvRule[:] = EMPTY_EXTENSION_ENV_RULES,
    env_bytes: const u8[:] = EMPTY_EXTENSION_ENV_BYTES,
    has_dynamic: bool = false,
    default_index: i64 = -1,
}

const EMPTY_COMPILED_EXTENSION_MAP = CompiledExtensionMap {
};

struct ExtensionLookupResult {
    found: bool,
    is_default: bool,
    entry_index: i64,
    kind: ExtensionHandlerKind,
    handler_id: i64,
    env_start: i64,
    env_count: i64,
}
