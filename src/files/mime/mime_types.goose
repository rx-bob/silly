namespace silly;

enum MimePriority {
    Normal,
    Highest
}

struct MimeAttributes {
    is_compressible: bool = false,
    priority: MimePriority = MimePriority.Normal
}

enum MimeError {
    None,
    InvalidExtension,
    InvalidMediaType,
    InvalidPriority,
    InvalidCompressible,
    EntryLimit,
    DuplicateExtension,
}

struct MimeMapLimits {
    entries_max: i64 = 512,
    extension_bytes_max: i64 = 64,
    media_type_bytes_max: i64 = 256
}
struct DefaultMimeEntry {
    extension: const u8[:],
    media_type: const u8[:],
    attributes: MimeAttributes
}
struct MimeEntry {
    extension: u8[..64] = [],
    media_type: u8[..256] = [],
    attributes: MimeAttributes = MimeAttributes {
    }
}
struct MimeLookupResult {
    media_type: const u8[:],
    attributes: MimeAttributes,
    matched: bool
}
struct MimeMap {
    default_type: u8[..256] = [],
    default_attributes: MimeAttributes = MimeAttributes {
    },
    limits: MimeMapLimits = MimeMapLimits {
    },
    sorted: bool = true,
    entries: MimeEntry[>..] = []
}
struct CompiledMimeMap {
    entries: const MimeEntry[:] = EMPTY_MIME_ENTRIES,
    default_type: const u8[:] = DEFAULT_MIME_TYPE,
    default_attributes: MimeAttributes = MimeAttributes {
    }
}

const DEFAULT_MIME_TYPE: const u8[:] = "application/octet-stream";
const EMPTY_MIME_ENTRIES: MimeEntry[0] = [];
const EMPTY_COMPILED_MIME_MAP = CompiledMimeMap {
    entries: EMPTY_MIME_ENTRIES,
    default_type: DEFAULT_MIME_TYPE,
    default_attributes: MimeAttributes {
        is_compressible: false,
        priority: MimePriority.Normal
    },
};

fn mime_ascii_lower(byte: u8) -> u8 {
    if byte >= 'A' && byte <= 'Z' {
        return byte + 32;
    }
    return byte;
}

fn mime_eq_ignore_case(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        if mime_ascii_lower(a[i]) != mime_ascii_lower(b[i]) {
            return false;
        }
    }
    return true;
}

fn mime_starts_with_ignore_case(value: const u8[:], prefix: const u8[:]) -> bool {
    if value.len < prefix.len {
        return false;
    }
    return mime_eq_ignore_case(value[..prefix.len], prefix);
}

fn mime_valid_token(token: const u8[:]) -> bool {
    if token.len == 0 {
        return false;
    }
    for byte in token {
        if byte <= 32 || byte >= 127 {
            return false;
        }
        if byte == '(' || byte == ')' || byte == '<' || byte == '>' || byte == '@'
            || byte == ',' || byte == ';' || byte == ':' || byte == '\\' || byte == '"'
            || byte == '/' || byte == '[' || byte == ']' || byte == '?' || byte == '=' {
                return false;
        }
    }
    return true;
}

fn mime_valid_media_type(media: const u8[:]) -> bool {
    if media.len == 0 || media.len > 256 {
        return false;
    }
    for byte in media {
        if byte < 32 || byte >= 127 {
            return false;
        }
    }
    var semi: i64 = media.len;
    for i in media.len {
        if media[i] == ';' {
            semi = i;
            break;
        }
    }
    var base_end = semi;
    while base_end > 0 && (media[base_end - 1] == ' ' || media[base_end - 1] == '\t') {
        base_end -= 1;
    }
    let base = media[..base_end];
    var slash: i64 = -1;
    for i in base.len {
        if base[i] == '/' {
            slash = i;
            break;
        }
    }
    if slash <= 0 || slash >= base.len - 1 {
        return false;
    }
    return mime_valid_token(base[..slash]) && mime_valid_token(base[slash + 1..]);
}

fn mime_normalize_extension(raw: const u8[:], out: u8[..64]&) -> bool {
    out.clear();
    if raw.len == 0 {
        return false;
    }
    var start: i64 = 0;
    if raw[0] == '.' {
        start = 1;
    }
    let stripped = raw[start..];
    if stripped.len == 0 || stripped.len > 64 {
        return false;
    }
    for byte in stripped {
        if byte <= 32 || byte >= 127 || byte == '.' || byte == '/' || byte == '\\' {
            return false;
        }
        out.append([mime_ascii_lower(byte)]);
    }
    return true;
}

fn default_mime_attributes(media_type: const u8[:]) -> MimeAttributes {
    var base_end = media_type.len;
    for i in media_type.len {
        if media_type[i] == ';' {
            base_end = i;
            break;
        }
    }
    while base_end > 0 && (media_type[base_end - 1] == ' ' || media_type[base_end - 1] == '\t') {
        base_end -= 1;
    }
    let base = media_type[..base_end];
    var priority = MimePriority.Normal;
    if mime_eq_ignore_case(base, "text/css")
        || mime_eq_ignore_case(base, "text/javascript")
        || mime_eq_ignore_case(base, "application/javascript")
        || mime_eq_ignore_case(base, "application/ecmascript") {
            priority = MimePriority.Highest;
    }
    let is_compressible = mime_starts_with_ignore_case(base, "text/")
        || mime_eq_ignore_case(base, "application/javascript")
        || mime_eq_ignore_case(base, "application/ecmascript")
        || mime_eq_ignore_case(base, "application/x-javascript")
        || mime_eq_ignore_case(base, "application/json")
        || mime_eq_ignore_case(base, "application/ld+json")
        || mime_eq_ignore_case(base, "application/manifest+json")
        || mime_eq_ignore_case(base, "application/xml")
        || mime_eq_ignore_case(base, "application/xhtml+xml")
        || mime_eq_ignore_case(base, "application/atom+xml")
        || mime_eq_ignore_case(base, "application/rss+xml")
        || mime_eq_ignore_case(base, "application/xslt+xml")
        || mime_eq_ignore_case(base, "application/wasm")
        || mime_eq_ignore_case(base, "application/postscript")
        || mime_eq_ignore_case(base, "application/rtf")
        || mime_eq_ignore_case(base, "application/vnd.ms-fontobject")
        || mime_eq_ignore_case(base, "application/x-font-ttf")
        || mime_eq_ignore_case(base, "application/x-font-opentype")
        || mime_eq_ignore_case(base, "application/x-sh")
        || mime_eq_ignore_case(base, "application/x-perl")
        || mime_eq_ignore_case(base, "application/x-tcl")
        || mime_eq_ignore_case(base, "application/x-tex")
        || mime_eq_ignore_case(base, "application/x-csh")
        || mime_eq_ignore_case(base, "application/x-sql")
        || mime_eq_ignore_case(base, "image/svg+xml")
        || mime_eq_ignore_case(base, "image/x-icon")
        || mime_eq_ignore_case(base, "image/vnd.microsoft.icon")
        || mime_eq_ignore_case(base, "image/bmp")
        || mime_eq_ignore_case(base, "font/ttf")
        || mime_eq_ignore_case(base, "font/otf");
    return MimeAttributes {
        is_compressible: is_compressible,
        priority: priority
    };
}
