namespace silly;

import .mime_defaults_tail;
import .mime_types;

const MIME_ATTR_NORMAL = MimeAttributes {
    is_compressible: false,
    priority: MimePriority.Normal
};
const MIME_ATTR_COMPRESSIBLE = MimeAttributes {
    is_compressible: true,
    priority: MimePriority.Normal
};
const MIME_ATTR_HIGHEST = MimeAttributes {
    is_compressible: true,
    priority: MimePriority.Highest
};

const DEFAULT_MIME_ENTRIES_HEAD: DefaultMimeEntry[62] = [
    DefaultMimeEntry {
        "3gp",
        "video/3gpp",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "3gpp",
        "video/3gpp",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "7z",
        "application/x-7z-compressed",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "ai",
        "application/postscript",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "asf",
        "video/x-ms-asf",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "asx",
        "video/x-ms-asf",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "atom",
        "application/atom+xml",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "avi",
        "video/x-msvideo",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "avif",
        "image/avif",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "bin",
        "application/octet-stream",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "bmp",
        "image/x-ms-bmp",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "br",
        "application/brotli",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "bz2",
        "application/x-bzip2",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "cco",
        "application/x-cocoa",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "crt",
        "application/x-x509-ca-cert",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "css",
        "text/css",
        MIME_ATTR_HIGHEST
    },
    DefaultMimeEntry {
        "csv",
        "text/csv",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "deb",
        "application/octet-stream",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "der",
        "application/x-x509-ca-cert",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "dll",
        "application/octet-stream",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "dmg",
        "application/octet-stream",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "doc",
        "application/msword",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "ear",
        "application/java-archive",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "eot",
        "application/vnd.ms-fontobject",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "eps",
        "application/postscript",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "epub",
        "application/epub+zip",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "exe",
        "application/octet-stream",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "flac",
        "audio/flac",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "flv",
        "video/x-flv",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "gif",
        "image/gif",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "gz",
        "application/gzip",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "htm",
        "text/html",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "html",
        "text/html",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "ico",
        "image/x-icon",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "ics",
        "text/calendar",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "img",
        "application/octet-stream",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "iso",
        "application/octet-stream",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "jad",
        "text/vnd.sun.j2me.app-descriptor",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "jar",
        "application/java-archive",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "jardiff",
        "application/x-java-archive-diff",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "jng",
        "image/x-jng",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "jpeg",
        "image/jpeg",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "jpg",
        "image/jpeg",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "js",
        "text/javascript",
        MIME_ATTR_HIGHEST
    },
    DefaultMimeEntry {
        "json",
        "application/json",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "jsonld",
        "application/ld+json",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "kar",
        "audio/midi",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "kml",
        "application/vnd.google-earth.kml+xml",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "kmz",
        "application/vnd.google-earth.kmz",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "m3u8",
        "application/vnd.apple.mpegurl",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "m4a",
        "audio/x-m4a",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "m4v",
        "video/x-m4v",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "md",
        "text/markdown",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "mid",
        "audio/midi",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "midi",
        "audio/midi",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "mjs",
        "text/javascript",
        MIME_ATTR_HIGHEST
    },
    DefaultMimeEntry {
        "mkv",
        "video/x-matroska",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "mml",
        "text/mathml",
        MIME_ATTR_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "mng",
        "video/x-mng",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "mov",
        "video/quicktime",
        MIME_ATTR_NORMAL
    },
    DefaultMimeEntry {
        "mp3",
        "audio/mpeg",
        MIME_ATTR_NORMAL
    },
];

const DEFAULT_MIME_COUNT: i64 = DEFAULT_MIME_ENTRIES_HEAD.len + DEFAULT_MIME_ENTRIES_TAIL.len;

fn default_mime_entry(index: i64) -> DefaultMimeEntry {
    if index < DEFAULT_MIME_ENTRIES_HEAD.len {
        return DEFAULT_MIME_ENTRIES_HEAD[index];
    }
    return DEFAULT_MIME_ENTRIES_TAIL[index - DEFAULT_MIME_ENTRIES_HEAD.len];
}
