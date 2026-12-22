namespace silly;

import .mime_types;

const MIME_ATTR_TAIL_NORMAL = MimeAttributes {
    is_compressible: false,
    priority: MimePriority.Normal
};
const MIME_ATTR_TAIL_COMPRESSIBLE = MimeAttributes {
    is_compressible: true,
    priority: MimePriority.Normal
};
const MIME_ATTR_TAIL_HIGHEST = MimeAttributes {
    is_compressible: true,
    priority: MimePriority.Highest
};

const DEFAULT_MIME_ENTRIES_TAIL: DefaultMimeEntry[62] = [
    DefaultMimeEntry {
        "mp4",
        "video/mp4",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "mpeg",
        "video/mpeg",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "mpg",
        "video/mpeg",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "msi",
        "application/octet-stream",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "msm",
        "application/octet-stream",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "msp",
        "application/octet-stream",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "ogg",
        "audio/ogg",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "ogv",
        "video/ogg",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "opus",
        "audio/opus",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "otf",
        "font/otf",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "pdf",
        "application/pdf",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "pem",
        "application/x-x509-ca-cert",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "pl",
        "application/x-perl",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "pm",
        "application/x-perl",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "png",
        "image/png",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "ppt",
        "application/vnd.ms-powerpoint",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "pptx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "prc",
        "application/x-pilot",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "ps",
        "application/postscript",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "ra",
        "audio/x-realaudio",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "rar",
        "application/x-rar-compressed",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "rpm",
        "application/x-redhat-package-manager",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "rss",
        "application/rss+xml",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "rtf",
        "application/rtf",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "run",
        "application/x-makeself",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "sea",
        "application/x-sea",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "shtml",
        "text/html",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "sit",
        "application/x-stuffit",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "svg",
        "image/svg+xml",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "svgz",
        "image/svg+xml",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "swf",
        "application/x-shockwave-flash",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "tar",
        "application/x-tar",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "tcl",
        "application/x-tcl",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "tif",
        "image/tiff",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "tiff",
        "image/tiff",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "tk",
        "application/x-tcl",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "toml",
        "application/toml",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "ts",
        "video/mp2t",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "ttf",
        "font/ttf",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "txt",
        "text/plain",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "war",
        "application/java-archive",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "wasm",
        "application/wasm",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "wav",
        "audio/wav",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "webm",
        "video/webm",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "webmanifest",
        "application/manifest+json",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "webp",
        "image/webp",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "wml",
        "text/vnd.wap.wml",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "wmlc",
        "application/vnd.wap.wmlc",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "wmv",
        "video/x-ms-wmv",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "woff",
        "font/woff",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "woff2",
        "font/woff2",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "xhtml",
        "application/xhtml+xml",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "xls",
        "application/vnd.ms-excel",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "xml",
        "text/xml",
        MIME_ATTR_TAIL_COMPRESSIBLE
    },
    DefaultMimeEntry {
        "xpi",
        "application/x-xpinstall",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "xspf",
        "application/xspf+xml",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "xz",
        "application/x-xz",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "yaml",
        "application/yaml",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "yml",
        "application/yaml",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "zip",
        "application/zip",
        MIME_ATTR_TAIL_NORMAL
    },
    DefaultMimeEntry {
        "zst",
        "application/zstd",
        MIME_ATTR_TAIL_NORMAL
    },
];
