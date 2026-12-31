namespace silly;

const BASIC_AUTH_FILE_BYTES_MAX: i64 = 262144;
const BASIC_AUTH_USERS_MAX: i64 = 4096;
const BASIC_AUTH_USERNAME_MAX: i64 = 128;
const BASIC_AUTH_PASSWORD_MAX: i64 = 512;
const BASIC_AUTH_CRED_B64_MAX: i64 = 1024;
const BASIC_AUTH_DECODED_MAX: i64 = 768;
const BASIC_AUTH_REALM_MAX: i64 = 255;
const BASIC_AUTH_DECLS_MAX: i64 = 256;
const ROUTE_BASIC_AUTH_ENABLED_BIT: i64 = 549755813888;

enum BasicAuthError {
    None,
    InvalidFile,
    TooLarge,
    TooManyUsers,
    InvalidLine,
    UnsupportedHash,
    InvalidHash,
    DuplicateUser,
    InvalidRealm,
    InvalidHeader,
    TooManyDecls,
}

enum BasicAuthHashKind {
    Apr1,
    Sha1,
}

enum BasicAuthOutcome {
    Allow,
    Challenge,
    DenyHtPath,
}

struct HtpasswdEntry {
    username_off: i64 = 0,
    username_len: i64 = 0,
    kind: BasicAuthHashKind = BasicAuthHashKind.Apr1,
    salt: u8[8] = [0; 8],
    salt_len: i64 = 0,
    digest: u8[22] = [0; 22],
    digest_len: i64 = 0,
}

struct HtpasswdStore {
    entries: HtpasswdEntry[..4096] = [],
    names: u8[..262144] = [],
}

struct CompiledHtpasswd {
    error: BasicAuthError = BasicAuthError.None,
    error_line: i64 = 0,
    store: HtpasswdStore = HtpasswdStore {
    },
    user_count: i64 = 0,
}

struct BasicAuthDecision {
    outcome: BasicAuthOutcome = BasicAuthOutcome.Allow,
    realm: u8[..255] = [],
    status: i32 = 200,
    username: u8[..128] = [],
}
