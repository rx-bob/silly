import cli from "../../../cmd/silly-server";
import silly from "../../..";

import cli.config;
import cli.configuration.types;

fn check_compression_directives() {
    var comp_cfg = standalone::Config {
    };
    let comp_yaml = str("listen: 8080\ncompress: ON\ncompress-minimum-size: 256\nhosts:\n  app.local:\n",
        "    compress:\n      gzip: 6\n      brotli: 4\n      zstd: OFF\n    paths:\n      /raw:\n",
        "        compress: OFF\n        file.dir: public\n      /small:\n        compress-minimum-size: 2048\n",
        "        gzip: ON\n        file.dir: public\n      /inherited:\n        file.dir: public\n");
    assert(standalone::parse_config("site.conf", comp_yaml, comp_cfg).ok);
    assert(comp_cfg.compression_declared);
    assert(comp_cfg.min_size_declared);
    assert(comp_cfg.compression.enabled);
    assert(comp_cfg.compression.gzip);
    assert(comp_cfg.compression.brotli);
    assert(comp_cfg.compression.zstd);
    assert(comp_cfg.compression.gzip_quality == 1);
    assert(comp_cfg.compression.brotli_quality == 1);
    assert(comp_cfg.compression.zstd_quality == 3);
    assert(comp_cfg.compression.min_size == 256);

    assert(comp_cfg.hosts.len == 1);
    assert(comp_cfg.hosts[0].compression_declared);
    assert(!comp_cfg.hosts[0].min_size_declared);
    assert(comp_cfg.hosts[0].compression.enabled);
    assert(comp_cfg.hosts[0].compression.gzip);
    assert(comp_cfg.hosts[0].compression.brotli);
    assert(!comp_cfg.hosts[0].compression.zstd);
    assert(comp_cfg.hosts[0].compression.gzip_quality == 6);
    assert(comp_cfg.hosts[0].compression.brotli_quality == 4);
    assert(comp_cfg.hosts[0].compression.min_size == 256);

    check_compression_paths(comp_cfg);
    check_compression_invalid_configs();
}

fn check_compression_paths(comp_cfg: standalone::Config&) {
    assert(comp_cfg.paths.len == 3);
    assert(comp_cfg.paths[0].compression_declared);
    assert(!comp_cfg.paths[0].min_size_declared);
    assert(!comp_cfg.paths[0].compression.enabled);
    assert(comp_cfg.paths[0].compression.min_size == 256);

    assert(comp_cfg.paths[1].compression_declared);
    assert(comp_cfg.paths[1].min_size_declared);
    assert(comp_cfg.paths[1].compression.enabled);
    assert(comp_cfg.paths[1].compression.gzip);
    assert(!comp_cfg.paths[1].compression.brotli);
    assert(!comp_cfg.paths[1].compression.zstd);
    assert(comp_cfg.paths[1].compression.min_size == 2048);

    assert(!comp_cfg.paths[2].compression_declared);
    assert(!comp_cfg.paths[2].min_size_declared);
    assert(comp_cfg.paths[2].compression.enabled);
    assert(comp_cfg.paths[2].compression.gzip);
    assert(comp_cfg.paths[2].compression.brotli);
    assert(!comp_cfg.paths[2].compression.zstd);
    assert(comp_cfg.paths[2].compression.gzip_quality == 6);
    assert(comp_cfg.paths[2].compression.brotli_quality == 4);
}

fn check_compression_sequence_and_br_alias() {
    var seq_cfg = standalone::Config {
    };
    let seq_yaml = str(
        "listen: 8080\ncompress: [ gzip, br ]\nhosts:\n  a.local:\n",
        "    compress:\n      gzip: 6\n      br: 4\n      zstd: 5\n    paths:\n",
        "      /only-zstd:\n        compress: [ zstd ]\n        file.dir: public\n",
        "      /status:\n        status: ON\n        header.set: \"X-Compress-Hint: off\"\n",
        "      /metrics:\n        prometheus: ON\n        header.set: \"X-Compress-Hint: off\"\n",
    );
    assert(standalone::parse_config("site.conf", seq_yaml, seq_cfg).ok);
    assert(seq_cfg.compression.enabled);
    assert(seq_cfg.compression.gzip);
    assert(seq_cfg.compression.brotli);
    assert(!seq_cfg.compression.zstd);
    assert(seq_cfg.compression.gzip_quality == 1);
    assert(seq_cfg.compression.brotli_quality == 1);

    assert(seq_cfg.hosts[0].compression.enabled);
    assert(seq_cfg.hosts[0].compression.gzip_quality == 6);
    assert(seq_cfg.hosts[0].compression.brotli_quality == 4);
    assert(seq_cfg.hosts[0].compression.zstd_quality == 5);

    assert(seq_cfg.paths[0].compression.enabled);
    assert(!seq_cfg.paths[0].compression.gzip);
    assert(!seq_cfg.paths[0].compression.brotli);
    assert(seq_cfg.paths[0].compression.zstd);
    assert(seq_cfg.paths[0].compression.zstd_quality == 3);
    assert(seq_cfg.paths[1].header_count == 1);
    assert(seq_cfg.paths[2].header_count == 1);
}

fn check_compression_invalid_configs() {
    check_compression_sequence_and_br_alias();
    for bad_comp in[
        "listen: 8080\ncompress: {gzip: 10}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {brotli: 12}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {br: 12}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {zstd: 0}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {zstd: 23}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {deflate: ON}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {br: 4, brotli: 2}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: {gzip: {quality: 6}}\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: []\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: [ON]\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress: [br, brotli]\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress-minimum-size: -1\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ncompress-minimum-size: abc\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
        "listen: 8080\ngzip: 6\nhosts: {a: {paths: {/: {file.dir: public}}}}\n",
    ] {
        var bad_comp_cfg = standalone::Config {
        };
        assert(!standalone::parse_config("site.conf", bad_comp, bad_comp_cfg).ok);
    }
}
