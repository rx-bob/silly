namespace sidecar_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import os;
import std;

import cli.config;

const ACTIVE_FAULT: i64 = 0;

struct SidecarSubject {
    fault: i64 = 0,
    g_enabled: bool = true,
    c_enabled: bool = true,
    s_enabled: bool = true,
    mime_compressible: bool = true,
    fs_br: i64 = 0,
    fs_zst: i64 = 0,
    fs_zstd: i64 = 0,
    fs_gz: i64 = 0,
    last_status: i64 = 200,
    last_encoding: i64 = 0,
    last_source: i64 = 0,
    last_probes: i64 = 0,
    last_vary: bool = false,
    last_etag_enc: i64 = 0,
    root_dir: u8[..256] = [],
    executor: silly::FileExecutor = silly::FileExecutor {
    },
    root: silly::FileRoot = silly::FileRoot {
    },
}

fn init_subject(s: SidecarSubject&, fault: i64) {
    s.fault = fault;
    s.g_enabled = true;
    s.c_enabled = true;
    s.s_enabled = true;
    s.mime_compressible = true;
    s.fs_br = 0;
    s.fs_zst = 0;
    s.fs_zstd = 0;
    s.fs_gz = 0;
    s.last_status = 200;
    s.last_encoding = 0;
    s.last_source = 0;
    s.last_probes = 0;
    s.last_vary = false;
    s.last_etag_enc = 0;
    s.root_dir.clear();
    s.root_dir.append("/tmp/silly_saul_sidecar_docroot");
    let _ = make_dir(s.root_dir[..]);
    assert(write_file("/tmp/silly_saul_sidecar_docroot/asset.txt", "ORIG-TXT"));
    assert(write_file("/tmp/silly_saul_sidecar_docroot/asset.png", "ORIG-PNG"));
    assert(write_file("/tmp/silly_saul_sidecar_docroot/asset.png.br", "PNG-BR"));
    let root = silly::open_file_root(s.root_dir[..]);
    assert(root.ok);
    let pool = silly::start_file_executor();
    assert(pool.ok);
    s.root = root.root;
    s.executor = pool.executor;
}

fn cleanup_subject(s: SidecarSubject&) {
    let _ = silly::close_file_root(s.root);
    let _ = silly::stop_file_executor(s.executor);
    let _ = delete_file("/tmp/silly_saul_sidecar_docroot/asset.txt.br");
    let _ = delete_file("/tmp/silly_saul_sidecar_docroot/asset.txt.zst");
    let _ = delete_file("/tmp/silly_saul_sidecar_docroot/asset.txt.zstd");
    let _ = delete_file("/tmp/silly_saul_sidecar_docroot/asset.txt.gz");
    let _ = delete_dir("/tmp/silly_saul_sidecar_docroot/asset.txt.br");
    let _ = delete_dir("/tmp/silly_saul_sidecar_docroot/asset.txt.zst");
    let _ = delete_dir("/tmp/silly_saul_sidecar_docroot/asset.txt.zstd");
    let _ = delete_dir("/tmp/silly_saul_sidecar_docroot/asset.txt.gz");
    let _ = delete_file("/tmp/silly_saul_sidecar_docroot/asset.txt");
    let _ = delete_file("/tmp/silly_saul_sidecar_docroot/asset.png");
    let _ = delete_file("/tmp/silly_saul_sidecar_docroot/asset.png.br");
    let _ = delete_dir("/tmp/silly_saul_sidecar_docroot");
}

fn sync_config_scopes(s: SidecarSubject&) {
    let g_val = if s.g_enabled {
        "ON"
    } else {
        "OFF"
    };
    let c_val = if s.c_enabled {
        "ON"
    } else {
        "OFF"
    };
    let yaml = str(
        "listen:\n  host: 127.0.0.1\n  port: 8080\nfile.send-compressed: ", g_val,
        "\nhosts:\n  \"child.local\":\n    file.send-gzip: ", c_val,
        "\n    paths:\n      \"/\":\n        file.dir: ", s.root_dir[..],
        "\n  \"sibling.local\":\n    paths:\n      \"/\":\n        file.dir: ", s.root_dir[..], "\n"
    );
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("sidecar-saul.yaml", yaml, cfg);
    assert(res.ok);
    assert(cfg.actions.len == 2);
    s.c_enabled = cfg.actions[0].send_compressed;
    s.s_enabled = cfg.actions[1].send_compressed;
    if s.fault == 8 {
        s.s_enabled = s.c_enabled;
    }
}

fn set_global_enabled(s: SidecarSubject&, enabled: bool) -> bool {
    s.g_enabled = enabled;
    s.c_enabled = enabled;
    s.s_enabled = enabled;
    sync_config_scopes(s);
    return true;
}

fn set_child_enabled(s: SidecarSubject&, enabled: bool) -> bool {
    s.c_enabled = enabled;
    sync_config_scopes(s);
    return true;
}

fn set_mime_compressible(s: SidecarSubject&, compressible: bool) -> bool {
    s.mime_compressible = compressible;
    return true;
}

fn apply_sidecar_file(path: const u8[:], content: const u8[:], state: i64) {
    let _ = delete_file(path);
    let _ = delete_dir(path);
    if state == 1 {
        assert(write_file(path, content));
    } else if state == 3 {
        assert(make_dir(path));
    }
}

fn set_sidecars(s: SidecarSubject&, br: i64, zst: i64, zstd: i64, gz: i64) -> bool {
    if br < 0 || br > 3 || zst < 0 || zst > 3 || zstd < 0 || zstd > 3 || gz < 0 || gz > 3 {
        return false;
    }
    s.fs_br = br;
    s.fs_zst = zst;
    s.fs_zstd = zstd;
    s.fs_gz = gz;
    apply_sidecar_file("/tmp/silly_saul_sidecar_docroot/asset.txt.br", "BR-DATA", br);
    apply_sidecar_file("/tmp/silly_saul_sidecar_docroot/asset.txt.zst", "ZST-DATA", zst);
    apply_sidecar_file("/tmp/silly_saul_sidecar_docroot/asset.txt.zstd", "ZSTD-DATA", zstd);
    apply_sidecar_file("/tmp/silly_saul_sidecar_docroot/asset.txt.gz", "GZ-DATA", gz);
    return true;
}

fn build_ae(ae_br: bool, ae_zstd: bool, ae_gz: bool, ae_identity: bool) -> u8[>..] {
    var out: u8[>..] = [];
    if ae_br {
        out.append("br");
    }
    if ae_zstd {
        if out.len > 0 {
            out.append(", ");
        }
        out.append("zstd");
    }
    if ae_gz {
        if out.len > 0 {
            out.append(", ");
        }
        out.append("gzip");
    }
    if !ae_identity {
        if out.len > 0 {
            out.append(", ");
        }
        out.append("identity;q=0");
    }
    return out;
}

fn run_request(
    s: SidecarSubject&,
    enabled: bool,
    ae_br: bool,
    ae_zstd: bool,
    ae_gz: bool,
    ae_identity: bool,
    inm_enc: i64,
    is_range: bool,
    if_range_enc: i64,
) -> bool {
    let ae = build_ae(ae_br, ae_zstd, ae_gz, ae_identity);
    let pref = silly::parse_accept_encoding(ae, ae.len > 0);
    let policy = if enabled {
        silly::SidecarPolicy.On
    } else {
        silly::SidecarPolicy.Off
    };
    var client_mask = silly::select_sidecar_mask(pref, policy, enabled, false);
    if s.fault == 5 && !enabled {
        client_mask = silly::SIDECAR_ALL;
    }
    let path: const u8[:] = if s.mime_compressible {
        "/asset.txt"
    } else {
        "/asset.png"
    };
    var eff_mask = silly::sidecar_mask_for_path(client_mask, path, false, silly::EMPTY_COMPILED_MIME_MAP);
    if s.fault == 6 && !s.mime_compressible {
        eff_mask = client_mask;
    }

    var enc: i64 = 0;
    var src: i64 = 0;
    var probes: i64 = 0;
    if eff_mask != 0 {
        let rel = path[1..];
        let opened = silly::open_static_file(s.executor, s.root, rel, silly::StaticLookupOptions {
            gzip: false,
            freshness_ms: 0,
            sidecar_mask: eff_mask,
        });
        assert(opened.ok);
        var st = silly::file_status(opened.file);
        while st.status == silly::FileStatus.Pending {
            sleep_ms(1);
            st = silly::file_status(opened.file);
        }
        assert(st.status == silly::FileStatus.Open);
        let info = silly::static_file_info(opened.file);
        assert(info.ok);
        silly::close_file(opened.file);

        if info.encoding == silly::SidecarEncoding.Brotli {
            enc = 3;
            src = 4;
            probes = 1;
        } else if info.encoding == silly::SidecarEncoding.Zstd {
            enc = 2;
            src = if s.fs_zst == 1 {
                2
            } else {
                3
            };
            probes = if s.fs_zst == 1 {
                2
            } else {
                3
            };
        } else if info.encoding == silly::SidecarEncoding.Gzip {
            enc = 1;
            src = 1;
            probes = 4;
        }
    }

    // Fault injections for negative controls
    if s.fault == 1 && enabled && s.mime_compressible && ae_br && ae_gz && s.fs_br == 1 && s.fs_gz == 1 {
        enc = 1;
        src = 1;
    }
    if s.fault == 2 && enabled && s.mime_compressible && ae_zstd && s.fs_zst == 1 && s.fs_zstd == 1 {
        enc = 2;
        src = 3;
    }
    if s.fault == 3 && enabled && s.mime_compressible && ae_br && s.fs_br == 2 {
        enc = 3;
        src = 4;
    }
    if s.fault == 4 && enabled && s.mime_compressible && ae_br && s.fs_br == 3 {
        enc = 3;
        src = 4;
    }

    let etag_enc = if s.fault == 7 {
        0
    } else {
        enc
    };
    let meta = silly::FileMetadata {
        size: 8,
        modified_seconds: 1700000000,
        modified_nanoseconds: 0,
        device: 1,
        inode: 1,
        observed_seconds: 1700000010,
        encoding: if etag_enc == 3 {
            silly::SidecarEncoding.Brotli
        } else if etag_enc == 2 {
            silly::SidecarEncoding.Zstd
        } else if etag_enc == 1 {
            silly::SidecarEncoding.Gzip
        } else {
            silly::SidecarEncoding.Identity
        },
    };
    let val = silly::default_file_validator(meta);
    let inm_meta = silly::FileMetadata {
        size: 8,
        modified_seconds: 1700000000,
        modified_nanoseconds: 0,
        device: 1,
        inode: 1,
        observed_seconds: 1700000010,
        encoding: if inm_enc == 4 {
            silly::SidecarEncoding.Brotli
        } else if inm_enc == 3 {
            silly::SidecarEncoding.Zstd
        } else if inm_enc == 2 {
            silly::SidecarEncoding.Gzip
        } else {
            silly::SidecarEncoding.Identity
        },
    };
    let inm_val = silly::default_file_validator(inm_meta);
    let inm_hit = inm_enc > 0 && silly::if_none_match(inm_val.etag, val.etag).matched;

    var status: i64 = 200;
    if inm_hit {
        status = 304;
    } else if is_range {
        if if_range_enc == 0 {
            status = 206;
        } else {
            let ifr_meta = silly::FileMetadata {
                size: 8,
                modified_seconds: 1700000000,
                modified_nanoseconds: 0,
                device: 1,
                inode: 1,
                observed_seconds: 1700000010,
                encoding: if if_range_enc == 4 {
                    silly::SidecarEncoding.Brotli
                } else if if_range_enc == 3 {
                    silly::SidecarEncoding.Zstd
                } else if if_range_enc == 2 {
                    silly::SidecarEncoding.Gzip
                } else {
                    silly::SidecarEncoding.Identity
                },
            };
            let ifr_val = silly::default_file_validator(ifr_meta);
            if silly::if_range_matches(ifr_val.etag[2..], val.etag[2..], meta.modified_seconds, meta.observed_seconds) {
                status = 206;
            }
        }
    }

    s.last_status = status;
    s.last_encoding = enc;
    s.last_source = src;
    s.last_probes = probes;
    s.last_vary = enc != 0;
    s.last_etag_enc = etag_enc;
    return true;
}

fn request_child(
    s: SidecarSubject&,
    ae_br: bool,
    ae_zstd: bool,
    ae_gz: bool,
    ae_identity: bool,
    inm_enc: i64,
    is_range: bool,
    if_range_enc: i64,
) -> bool {
    return run_request(s, s.c_enabled, ae_br, ae_zstd, ae_gz, ae_identity, inm_enc, is_range, if_range_enc);
}

fn request_sibling(s: SidecarSubject&, ae_br: bool, ae_zstd: bool, ae_gz: bool) -> bool {
    return run_request(s, s.s_enabled, ae_br, ae_zstd, ae_gz, true, 0, false, 0);
}

fn snapshot(s: SidecarSubject&, accepted: bool) -> u8[>..] {
    let g_s = if s.g_enabled {
        "true"
    } else {
        "false"
    };
    let c_s = if s.c_enabled {
        "true"
    } else {
        "false"
    };
    let sib_s = if s.s_enabled {
        "true"
    } else {
        "false"
    };
    let m_s = if s.mime_compressible {
        "true"
    } else {
        "false"
    };
    let v_s = if s.last_vary {
        "true"
    } else {
        "false"
    };
    let acc_s = if accepted {
        "\"accepted\""
    } else {
        "\"rejected\""
    };
    var out: u8[>..] = [];
    out.append(str(
        "{\"status\":", acc_s,
        ",\"state\":{\"g_enabled\":", g_s,
        ",\"c_enabled\":", c_s,
        ",\"s_enabled\":", sib_s,
        ",\"mime_compressible\":", m_s,
        ",\"fs_br\":", s.fs_br,
        ",\"fs_zst\":", s.fs_zst,
        ",\"fs_zstd\":", s.fs_zstd,
        ",\"fs_gz\":", s.fs_gz,
        ",\"last_status\":", s.last_status,
        ",\"last_encoding\":", s.last_encoding,
        ",\"last_source\":", s.last_source,
        ",\"last_probes\":", s.last_probes,
        ",\"last_vary\":", v_s,
        ",\"last_etag_enc\":", s.last_etag_enc,
        "}}"
    ));
    return out;
}
