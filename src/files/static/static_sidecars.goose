namespace silly;

import src.files.core.file_types;
import src.files.mime.mime_lookup;
import src.files.mime.mime_types;
import src.http.core.accept_encoding;

const SIDECAR_NONE: u8 = 0;
const SIDECAR_GZIP: u8 = 1;
const SIDECAR_ZSTD: u8 = 2;
const SIDECAR_BROTLI: u8 = 4;
const SIDECAR_ALL: u8 = 7;
const SIDECAR_COMPRESSED_ONLY: u8 = 8;
const SIDECAR_GUNZIP: u8 = 16;

enum SidecarPolicy {
    Inherit,
    Off,
    On,
    GzipOnly,
    Gunzip,
}

fn effective_sidecar_policy(policy: SidecarPolicy, legacy_gzip: bool) -> SidecarPolicy {
    if policy == SidecarPolicy.Inherit {
        return if legacy_gzip {
            SidecarPolicy.On
        } else {
            SidecarPolicy.Off
        };
    }
    return policy;
}

fn sidecar_policy_mask(policy: SidecarPolicy, legacy_gzip: bool) -> u8 {
    let effective = effective_sidecar_policy(policy, legacy_gzip);
    if effective == SidecarPolicy.On || effective == SidecarPolicy.Gunzip {
        return SIDECAR_ALL;
    }
    if effective == SidecarPolicy.GzipOnly {
        return SIDECAR_GZIP;
    }
    return SIDECAR_NONE;
}

fn select_sidecar_mask(
    pref: EncodingPreference,
    policy: SidecarPolicy,
    legacy_gzip: bool,
    overflow: bool,
) -> u8 {
    if overflow || !pref.valid {
        return SIDECAR_NONE;
    }
    let allowed = sidecar_policy_mask(policy, legacy_gzip);
    if allowed == SIDECAR_NONE {
        return SIDECAR_NONE;
    }
    var mask: u8 = SIDECAR_NONE;
    if (allowed & SIDECAR_BROTLI) != 0 && pref.brotli > 0 && pref.brotli >= pref.identity {
        mask |= SIDECAR_BROTLI;
    }
    if (allowed & SIDECAR_ZSTD) != 0 && pref.zstd > 0 && pref.zstd >= pref.identity {
        mask |= SIDECAR_ZSTD;
    }
    if (allowed & SIDECAR_GZIP) != 0 && pref.gzip > 0 && pref.gzip >= pref.identity {
        mask |= SIDECAR_GZIP;
    }
    return mask;
}

fn select_sidecar_open_mask(
    pref: EncodingPreference,
    policy: SidecarPolicy,
    legacy_gzip: bool,
    overflow: bool,
) -> u8 {
    if overflow || !pref.valid {
        return SIDECAR_NONE;
    }
    let effective = effective_sidecar_policy(policy, legacy_gzip);
    if effective == SidecarPolicy.Off {
        return SIDECAR_NONE;
    }
    let codec = select_sidecar_mask(pref, policy, legacy_gzip, overflow);
    if effective == SidecarPolicy.Gunzip {
        return codec | SIDECAR_COMPRESSED_ONLY | SIDECAR_GUNZIP;
    }
    if codec != SIDECAR_NONE {
        return codec | SIDECAR_COMPRESSED_ONLY;
    }
    return SIDECAR_NONE;
}

fn sidecar_path_compressible(
    path: const u8[:],
    has_mime_map: bool,
    mime_map: CompiledMimeMap,
) -> bool {
    if has_mime_map {
        return mime_lookup_path(mime_map, path).attributes.is_compressible;
    }
    return mime_lookup_default_path(path).attributes.is_compressible;
}

fn sidecar_mask_for_path(
    client_mask: u8,
    path: const u8[:],
    has_mime_map: bool,
    mime_map: CompiledMimeMap,
) -> u8 {
    if client_mask == SIDECAR_NONE {
        return SIDECAR_NONE;
    }
    if !sidecar_path_compressible(path, has_mime_map, mime_map) {
        return SIDECAR_NONE;
    }
    return client_mask;
}

fn sidecar_header_value(encoding: SidecarEncoding) -> const u8[:] {
    if encoding == SidecarEncoding.Brotli {
        return "br";
    }
    if encoding == SidecarEncoding.Zstd {
        return "zstd";
    }
    if encoding == SidecarEncoding.Gzip {
        return "gzip";
    }
    return "";
}

fn sidecar_encoding_from_info(raw: i64) -> SidecarEncoding {
    if raw == 5 {
        return SidecarEncoding.Brotli;
    }
    if raw == 4 {
        return SidecarEncoding.Zstd;
    }
    if raw == 3 {
        return SidecarEncoding.Gzip;
    }
    return SidecarEncoding.Identity;
}
