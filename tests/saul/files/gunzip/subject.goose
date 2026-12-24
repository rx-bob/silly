namespace gunzip_subject;

import cli from "../../../../cmd/silly-server";
import silly from "../../../..";

import os;
import std;

import cli.config;

const ACTIVE_FAULT: i64 = 0;

struct GunzipSubject {
    fault: i64 = 0,
    g_policy: i64 = 1,
    c_policy: i64 = 1,
    s_policy: i64 = 1,
    mime_compressible: bool = true,
    fs_orig: i64 = 1,
    fs_br: i64 = 0,
    fs_zst: i64 = 0,
    fs_gz: i64 = 0,
    last_status: i64 = 200,
    last_mode: i64 = 1,
    last_encoding: i64 = 0,
    last_inflated: bool = false,
    last_has_cl: bool = true,
    last_accept_ranges_none: bool = false,
    last_vary: bool = false,
    active_slots: i64 = 0,
    root_dir: u8[..256] = [],
    executor: silly::FileExecutor = silly::FileExecutor {
    },
    root: silly::FileRoot = silly::FileRoot {
    },
    valid_gz: u8[..256] = [],
}

struct RequestArgs {
    is_head: bool = false,
    ae_br: bool = false,
    ae_zstd: bool = false,
    ae_gz: bool = false,
    ae_identity: bool = true,
    inm_match: bool = false,
    is_range: bool = false,
}

fn policy_name(p: i64) -> const u8[:] {
    if p == 0 {
        return "OFF";
    }
    if p == 2 {
        return "gunzip";
    }
    return "ON";
}

fn policy_to_i64(p: silly::SidecarPolicy) -> i64 {
    if p == silly::SidecarPolicy.Off {
        return 0;
    }
    if p == silly::SidecarPolicy.Gunzip {
        return 2;
    }
    return 1;
}

fn policy_from_i64(p: i64) -> silly::SidecarPolicy {
    if p == 0 {
        return silly::SidecarPolicy.Off;
    }
    if p == 2 {
        return silly::SidecarPolicy.Gunzip;
    }
    return silly::SidecarPolicy.On;
}

fn make_valid_gz(out: u8[..256]&) {
    var buf: u8[128] = [0; 128];
    let n = silly::compress_oneshot(silly::CompressionCodec.Gzip, 6, "saul-gunzip-payload", buf[..]);
    assert(n > 0);
    out.clear();
    out.append(buf[..n]);
}

fn init_subject(s: GunzipSubject&, fault: i64) {
    s.fault = fault;
    s.g_policy = 1;
    s.c_policy = 1;
    s.s_policy = 1;
    s.mime_compressible = true;
    s.fs_orig = 1;
    s.fs_br = 0;
    s.fs_zst = 0;
    s.fs_gz = 0;
    s.last_status = 200;
    s.last_mode = 1;
    s.last_encoding = 0;
    s.last_inflated = false;
    s.last_has_cl = true;
    s.last_accept_ranges_none = false;
    s.last_vary = false;
    s.active_slots = 0;
    make_valid_gz(s.valid_gz);
    s.root_dir.clear();
    s.root_dir.append("/tmp/silly_saul_gunzip_docroot");
    let _ = make_dir(s.root_dir[..]);
    assert(write_file("/tmp/silly_saul_gunzip_docroot/asset.txt", "ORIG-TXT"));
    assert(write_file("/tmp/silly_saul_gunzip_docroot/asset.png", "ORIG-PNG"));
    let root = silly::open_file_root(s.root_dir[..]);
    assert(root.ok);
    let pool = silly::start_file_executor();
    assert(pool.ok);
    s.root = root.root;
    s.executor = pool.executor;
}

fn cleanup_subject(s: GunzipSubject&) {
    let _ = silly::close_file_root(s.root);
    let _ = silly::stop_file_executor(s.executor);
    let _ = delete_file("/tmp/silly_saul_gunzip_docroot/asset.txt");
    let _ = delete_dir("/tmp/silly_saul_gunzip_docroot/asset.txt");
    let _ = delete_file("/tmp/silly_saul_gunzip_docroot/asset.txt.br");
    let _ = delete_dir("/tmp/silly_saul_gunzip_docroot/asset.txt.br");
    let _ = delete_file("/tmp/silly_saul_gunzip_docroot/asset.txt.zst");
    let _ = delete_dir("/tmp/silly_saul_gunzip_docroot/asset.txt.zst");
    let _ = delete_file("/tmp/silly_saul_gunzip_docroot/asset.txt.gz");
    let _ = delete_dir("/tmp/silly_saul_gunzip_docroot/asset.txt.gz");
    let _ = delete_file("/tmp/silly_saul_gunzip_docroot/asset.png");
    let _ = delete_file("/tmp/silly_saul_gunzip_docroot/asset.png.gz");
    let _ = delete_dir("/tmp/silly_saul_gunzip_docroot");
}

fn compile_policies(s: GunzipSubject&, g: i64, has_child: bool, c: i64) {
    let g_val = policy_name(g);
    let c_val = policy_name(c);
    var yaml: u8[>..] = [];
    yaml.append("listen:\n  host: 127.0.0.1\n  port: 8080\nfile.send-compressed: ");
    yaml.append(g_val);
    yaml.append("\nhosts:\n  \"child.local\":\n");
    if has_child {
        yaml.append("    file.send-compressed: ");
        yaml.append(c_val);
        yaml.append("\n");
    }
    yaml.append("    paths:\n      \"/\":\n        file.dir: ");
    yaml.append(s.root_dir[..]);
    yaml.append("\n  \"sibling.local\":\n    paths:\n      \"/\":\n        file.dir: ");
    yaml.append(s.root_dir[..]);
    yaml.append("\n");
    var cfg = standalone::Config {
    };
    let res = standalone::parse_config("gunzip-saul.yaml", yaml, cfg);
    assert(res.ok);
    assert(cfg.actions.len == 2);
    let child_p = policy_to_i64(cfg.actions[0].send_compressed_policy);
    let sib_p = policy_to_i64(cfg.actions[1].send_compressed_policy);
    s.g_policy = g;
    s.c_policy = child_p;
    s.s_policy = if s.fault == 8 && has_child {
        child_p
    } else {
        sib_p
    };
}

fn set_global_policy(s: GunzipSubject&, policy: i64) -> bool {
    if policy < 0 || policy > 2 {
        return false;
    }
    compile_policies(s, policy, false, policy);
    return true;
}

fn set_child_policy(s: GunzipSubject&, policy: i64) -> bool {
    if policy < 0 || policy > 2 {
        return false;
    }
    compile_policies(s, s.g_policy, true, policy);
    return true;
}

fn set_mime_compressible(s: GunzipSubject&, compressible: bool) -> bool {
    s.mime_compressible = compressible;
    return true;
}

fn place_variant(path: const u8[:], state: i64, data: const u8[:]) {
    let _ = delete_file(path);
    let _ = delete_dir(path);
    if state == 1 {
        assert(write_file(path, data));
    } else if state == 2 {
        assert(make_dir(path));
    } else if state == 3 {
        assert(write_file(path, "corrupt-not-gzip"));
    }
}

fn set_files(s: GunzipSubject&, orig: i64, br: i64, zst: i64, gz: i64) -> bool {
    if orig < 0 || orig > 2 || br < 0 || br > 2 || zst < 0 || zst > 2 || gz < 0 || gz > 3 {
        return false;
    }
    s.fs_orig = orig;
    s.fs_br = br;
    s.fs_zst = zst;
    s.fs_gz = gz;
    let _ = delete_file("/tmp/silly_saul_gunzip_docroot/asset.txt");
    let _ = delete_dir("/tmp/silly_saul_gunzip_docroot/asset.txt");
    if orig == 1 {
        assert(write_file("/tmp/silly_saul_gunzip_docroot/asset.txt", "ORIG-TXT"));
    }
    place_variant("/tmp/silly_saul_gunzip_docroot/asset.txt.br", br, "BR-DATA");
    place_variant("/tmp/silly_saul_gunzip_docroot/asset.txt.zst", zst, "ZST-DATA");
    place_variant("/tmp/silly_saul_gunzip_docroot/asset.txt.gz", gz, s.valid_gz[..]);
    let _ = delete_file("/tmp/silly_saul_gunzip_docroot/asset.png");
    let _ = delete_file("/tmp/silly_saul_gunzip_docroot/asset.png.gz");
    if orig == 1 {
        assert(write_file("/tmp/silly_saul_gunzip_docroot/asset.png", "ORIG-PNG"));
    }
    if gz == 1 {
        assert(write_file("/tmp/silly_saul_gunzip_docroot/asset.png.gz", s.valid_gz[..]));
    }
    return true;
}

fn build_ae(args: RequestArgs) -> u8[..128] {
    var ae: u8[..128] = [];
    if args.ae_br {
        ae.append("br");
    }
    if args.ae_zstd {
        if ae.len > 0 {
            ae.append(", ");
        }
        ae.append("zstd");
    }
    if args.ae_gz {
        if ae.len > 0 {
            ae.append(", ");
        }
        ae.append("gzip");
    }
    if !args.ae_identity {
        if ae.len > 0 {
            ae.append(", ");
        }
        ae.append("identity;q=0");
    }
    return ae;
}

fn run_gunzip_body(s: GunzipSubject&, file: silly::OwnedFile) -> bool {
    var transfer = silly::FileTransfer {
        file: file,
        ..
    };
    transfer.gunzip.enabled = true;
    var buf: u8[512] = [0; 512];
    for _ in 0..1000000 {
        var out = silly::ChunkWriter {
            bytes: buf[..],
            ..
        };
        let step = silly::file_step(transfer, silly::StreamEvent.Ready, out);
        match step {
            Done => {
                return true;
            },
            Failed _ => {
                if s.fault == 7 {
                    let _ = silly::gunzip_stream_open();
                }
                return false;
            },
            _ => {
            },
        }
    }
    silly::finish_file_transfer(transfer);
    return false;
}

fn exec_request(s: GunzipSubject&, policy_i: i64, args: RequestArgs) {
    if s.fs_orig == 2 && s.fault != 2 {
        s.last_status = 403;
        s.last_mode = 0;
        s.last_encoding = 0;
        s.last_inflated = false;
        s.last_has_cl = false;
        s.last_accept_ranges_none = false;
        s.last_vary = false;
        s.active_slots = silly::silly_compress_active_slots();
        return;
    }
    let ae = build_ae(args);
    let pref = silly::parse_accept_encoding(ae[..], ae.len > 0);
    var eff_policy = policy_from_i64(policy_i);
    if s.fault == 1 && policy_i == 0 {
        eff_policy = silly::SidecarPolicy.On;
    }
    if s.fault == 3 && policy_i == 1 {
        eff_policy = silly::SidecarPolicy.Gunzip;
    }
    var open_mask = silly::select_sidecar_open_mask(pref, eff_policy, false, false);
    if s.fault == 4 && policy_i == 2 && args.ae_gz {
        open_mask = silly::SIDECAR_COMPRESSED_ONLY | silly::SIDECAR_GUNZIP;
    }
    let rel = if s.mime_compressible {
        "asset.txt"
    } else {
        "asset.png"
    };
    let mask = silly::sidecar_mask_for_path(open_mask, rel, false, silly::EMPTY_COMPILED_MIME_MAP);
    let opened = silly::open_static_file(s.executor, s.root, rel, silly::StaticLookupOptions {
        sidecar_mask: mask,
        ..
    });
    assert(opened.ok);
    var status = silly::file_status(opened.file);
    while status.status == silly::FileStatus.Pending {
        status = silly::file_status(opened.file);
    }
    if status.status == silly::FileStatus.Failed {
        silly::close_file(opened.file);
        s.last_status = 404;
        s.last_mode = 0;
        s.last_encoding = 0;
        s.last_inflated = false;
        s.last_has_cl = false;
        s.last_accept_ranges_none = false;
        s.last_vary = false;
        s.active_slots = silly::silly_compress_active_slots();
        return;
    }
    let info = silly::static_file_info(opened.file);
    assert(info.ok);
    if info.gunzip {
        if !args.ae_identity {
            silly::close_file(opened.file);
            s.last_status = 406;
            s.last_mode = 0;
            s.last_encoding = 0;
            s.last_inflated = false;
            s.last_has_cl = false;
            s.last_accept_ranges_none = false;
            s.last_vary = false;
            s.active_slots = silly::silly_compress_active_slots();
            return;
        }
        s.last_mode = 3;
        s.last_encoding = 0;
        s.last_vary = true;
        s.last_has_cl = s.fault == 6;
        if args.inm_match {
            silly::close_file(opened.file);
            s.last_status = 304;
            s.last_inflated = s.fault == 5;
            s.last_accept_ranges_none = false;
        } else if args.is_head {
            silly::close_file(opened.file);
            s.last_status = 200;
            s.last_inflated = s.fault == 5;
            s.last_accept_ranges_none = true;
        } else {
            let ok = run_gunzip_body(s, opened.file);
            s.last_inflated = true;
            s.last_accept_ranges_none = true;
            s.last_status = if !ok {
                500
            } else if s.fault == 6 && args.is_range {
                206
            } else {
                200
            };
        }
        s.active_slots = silly::silly_compress_active_slots();
        return;
    }
    silly::close_file(opened.file);
    let enc = if info.encoding == silly::SidecarEncoding.Brotli {
        3
    } else if info.encoding == silly::SidecarEncoding.Zstd {
        2
    } else if info.encoding == silly::SidecarEncoding.Gzip {
        1
    } else {
        0
    };
    if enc == 0 && !args.ae_identity {
        s.last_status = 406;
        s.last_mode = 0;
        s.last_encoding = 0;
        s.last_inflated = false;
        s.last_has_cl = false;
        s.last_accept_ranges_none = false;
        s.last_vary = false;
        s.active_slots = silly::silly_compress_active_slots();
        return;
    }
    s.last_mode = if enc > 0 {
        2
    } else {
        1
    };
    s.last_encoding = enc;
    s.last_inflated = false;
    s.last_has_cl = true;
    s.last_accept_ranges_none = false;
    s.last_vary = policy_i != 0 && s.mime_compressible;
    s.last_status = if args.inm_match {
        304
    } else if args.is_range && !args.is_head {
        206
    } else {
        200
    };
    s.active_slots = silly::silly_compress_active_slots();
}

fn request_child(s: GunzipSubject&, args: RequestArgs) -> bool {
    exec_request(s, s.c_policy, args);
    return true;
}

fn request_sibling(s: GunzipSubject&, ae_br: bool, ae_zstd: bool, ae_gz: bool) -> bool {
    exec_request(s, s.s_policy, RequestArgs {
        ae_br: ae_br,
        ae_zstd: ae_zstd,
        ae_gz: ae_gz,
        ..
    });
    return true;
}

fn bstr(v: bool) -> const u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn snapshot(s: GunzipSubject&, accepted: bool) -> u8[>..] {
    if !accepted {
        return str("{\"status\":\"rejected\",\"reason\":\"invalid\"}");
    }
    return str(
        "{\"status\":\"accepted\",\"state\":{",
        "\"g_policy\":", s.g_policy,
        ",\"c_policy\":", s.c_policy,
        ",\"s_policy\":", s.s_policy,
        ",\"mime_compressible\":", bstr(s.mime_compressible),
        ",\"fs_orig\":", s.fs_orig,
        ",\"fs_br\":", s.fs_br,
        ",\"fs_zst\":", s.fs_zst,
        ",\"fs_gz\":", s.fs_gz,
        ",\"last_status\":", s.last_status,
        ",\"last_mode\":", s.last_mode,
        ",\"last_encoding\":", s.last_encoding,
        ",\"last_inflated\":", bstr(s.last_inflated),
        ",\"last_has_cl\":", bstr(s.last_has_cl),
        ",\"last_accept_ranges_none\":", bstr(s.last_accept_ranges_none),
        ",\"last_vary\":", bstr(s.last_vary),
        ",\"active_slots\":", s.active_slots,
        "}}",
    );
}
