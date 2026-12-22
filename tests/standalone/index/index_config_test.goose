import cli from "../../../cmd/silly-server";
import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

import cli.config;
import cli.configuration.types;

fn test_default_and_empty_and_scoping() {
    let yaml = str(
        "listen: 8080\n",
        "hosts:\n",
        "  \"default.test:8080\":\n",
        "    paths:\n",
        "      \"/\":\n",
        "        file.dir: /tmp\n",
        "  \"disabled.test:8080\":\n",
        "    file.index: []\n",
        "    paths:\n",
        "      \"/\":\n",
        "        file.dir: /tmp\n",
        "  \"custom.test:8080\":\n",
        "    file.index: [\"app.html\", \"fallback.txt\"]\n",
        "    paths:\n",
        "      \"/a\":\n",
        "        file.dir: /tmp\n",
        "      \"/b\":\n",
        "        file.dir: /tmp\n",
        "      \"/override\":\n",
        "        file.index: [\"only.htm\"]\n",
        "        file.dir: /tmp\n"
    );
    var cfg = standalone::Config {};
    let res = standalone::parse_config("test.conf", yaml, cfg);
    assert(res.ok);
    assert(cfg.actions.len == 5);
    // default.test -> -1 (default)
    assert(cfg.actions[0].index_list_id == -1);
    // disabled.test -> -2 (explicit empty)
    assert(cfg.actions[1].index_list_id == -2);
    // custom.test /a and /b share deduplicated span
    assert(cfg.actions[2].index_list_id >= 0);
    assert(cfg.actions[2].index_list_id == cfg.actions[3].index_list_id);
    let span = cfg.index_lists[cfg.actions[2].index_list_id];
    assert(span.entry_count == 2);
    assert(cfg.index_entries[span.entry_start].name[..] == "app.html");
    assert(cfg.index_entries[span.entry_start + 1].name[..] == "fallback.txt");
    // custom.test /override has its own span
    assert(cfg.actions[4].index_list_id >= 0);
    assert(cfg.actions[4].index_list_id != cfg.actions[2].index_list_id);
    let ospan = cfg.index_lists[cfg.actions[4].index_list_id];
    assert(ospan.entry_count == 1);
    assert(cfg.index_entries[ospan.entry_start].name[..] == "only.htm");
}

fn test_global_inheritance_and_invalid_rejections() {
    let yaml = str(
        "listen: 8080\n",
        "file.index: [\"g.html\"]\n",
        "hosts:\n",
        "  \"a.test:8080\":\n",
        "    paths:\n",
        "      \"/\":\n",
        "        file.dir: /tmp\n",
        "  \"b.test:8080\":\n",
        "    file.index: []\n",
        "    paths:\n",
        "      \"/\":\n",
        "        file.dir: /tmp\n"
    );
    var cfg = standalone::Config {};
    let res = standalone::parse_config("test.conf", yaml, cfg);
    assert(res.ok);
    assert(cfg.actions.len == 2);
    assert(cfg.actions[0].index_list_id == 0);
    assert(cfg.actions[1].index_list_id == -2);

    // Invalid scalar shape
    var bad1 = standalone::Config {};
    assert(!standalone::parse_config("bad1.conf", "listen: 8080\nfile.index: index.html\nhosts:\n  \"a:8080\":\n    paths:\n      \"/\":\n        file.dir: /tmp\n", bad1).ok);

    // Invalid traversal filename
    var bad2 = standalone::Config {};
    assert(!standalone::parse_config("bad2.conf", "listen: 8080\nfile.index: [\"../secret\"]\nhosts:\n  \"a:8080\":\n    paths:\n      \"/\":\n        file.dir: /tmp\n", bad2).ok);

    // Invalid slash filename
    var bad3 = standalone::Config {};
    assert(!standalone::parse_config("bad3.conf", "listen: 8080\nfile.index: [\"sub/index.html\"]\nhosts:\n  \"a:8080\":\n    paths:\n      \"/\":\n        file.dir: /tmp\n", bad3).ok);

    // Invalid empty filename
    var bad4 = standalone::Config {};
    assert(!standalone::parse_config("bad4.conf", "listen: 8080\nfile.index: [\"\"]\nhosts:\n  \"a:8080\":\n    paths:\n      \"/\":\n        file.dir: /tmp\n", bad4).ok);
}

fn main() {
    test_default_and_empty_and_scoping();
    test_global_inheritance_and_invalid_rejections();
    print("standalone file.index config tests passed\n");
}
