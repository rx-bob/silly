namespace silly;

import quill from "../../../vendors/quill";
import silly from "../../..";
import std;

fn test_default_entries_sorted() {
    assert(DEFAULT_MIME_ENTRIES.len >= 100);
    for i in DEFAULT_MIME_ENTRIES.len - 1 {
        assert(mime_bytes_less(DEFAULT_MIME_ENTRIES[i].extension, DEFAULT_MIME_ENTRIES[i + 1].extension));
    }
}

fn test_default_attributes() {
    let css = default_mime_attributes("text/css");
    assert(css.is_compressible);
    assert(css.priority == MimePriority.Highest);

    let js = default_mime_attributes("application/javascript; charset=utf-8");
    assert(js.is_compressible);
    assert(js.priority == MimePriority.Highest);

    let json = default_mime_attributes("application/json");
    assert(json.is_compressible);
    assert(json.priority == MimePriority.Normal);

    let png = default_mime_attributes("image/png");
    assert(!png.is_compressible);
    assert(png.priority == MimePriority.Normal);
}

fn test_normalize_extension() {
    var out: u8[..64] = [];
    assert(mime_normalize_extension(".HTML", out));
    assert(out[..] == "html");
    assert(mime_normalize_extension("css", out));
    assert(out[..] == "css");
    assert(!mime_normalize_extension("", out));
    assert(!mime_normalize_extension(".", out));
    assert(!mime_normalize_extension("a.b", out));
    assert(!mime_normalize_extension("a/b", out));
    assert(!mime_normalize_extension("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", out));
}

fn test_mime_map_lifecycle() {
    var map = mime_map_default();
    let compiled_default = mime_map_compile(map);
    assert(compiled_default.entries.len == DEFAULT_MIME_ENTRIES.len);

    var child = mime_map_clone(map);
    assert(mime_map_equal(compiled_default, mime_map_compile(child)));

    assert(mime_map_add(child, ".custom", "application/x-custom") == MimeError.None);
    assert(mime_map_remove(child, "html") == MimeError.None);
    assert(mime_map_set_default_type(child, "text/plain") == MimeError.None);

    let compiled_child = mime_map_compile(child);
    assert(!mime_map_equal(compiled_default, compiled_child));

    let hit = mime_lookup_ext(compiled_child, "CUSTOM");
    assert(hit.matched);
    assert(hit.media_type == "application/x-custom");

    let removed = mime_lookup_ext(compiled_child, "html");
    assert(!removed.matched);
    assert(removed.media_type == "text/plain");
    assert(removed.attributes.is_compressible);

    mime_map_clear(child);
    let cleared = mime_map_compile(child);
    assert(cleared.entries.len == 0);

    var limited = mime_map_empty();
    limited.limits.entries_max = 1;
    assert(mime_map_add(limited, "a", "text/plain") == MimeError.None);
    assert(mime_map_add(limited, "b", "text/plain") == MimeError.EntryLimit);
}

fn test_extract_extension() {
    var out: u8[..64] = [];
    assert(mime_extract_extension("/dir.v1/index.HTML?foo=bar", out));
    assert(out[..] == "html");

    assert(mime_extract_extension("/a/b/archive.tar.GZ", out));
    assert(out[..] == "gz");

    assert(mime_extract_extension("/a/b/data%2eJSON?x=1", out));
    assert(out[..] == "json");

    assert(!mime_extract_extension("/dir.v1/noext", out));
    assert(!mime_extract_extension("/dir/trailing.", out));
    assert(!mime_extract_extension("/dir/file.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", out));
    assert(mime_extract_extension("/dir/file.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", out));
    assert(out.len == 64);
}

fn test_lookup_vs_linear_scan() {
    for entry in DEFAULT_MIME_ENTRIES {
        let res = mime_lookup_default_ext(entry.extension);
        assert(res.matched);
        assert(res.media_type == entry.media_type);
        assert(res.attributes.is_compressible == entry.attributes.is_compressible);
        assert(res.attributes.priority == entry.attributes.priority);
    }

    let miss = mime_lookup_default_ext("nonexistent_ext_xyz");
    assert(!miss.matched);
    assert(miss.media_type == DEFAULT_MIME_TYPE);

    let path_hit = mime_lookup_default_path("/assets/app%2eCSS?v=42");
    assert(path_hit.matched);
    assert(path_hit.media_type == "text/css");
    assert(path_hit.attributes.is_compressible);
    assert(path_hit.attributes.priority == MimePriority.Highest);

    let path_miss = mime_lookup_default_path("/assets.css/readme");
    assert(!path_miss.matched);
    assert(path_miss.media_type == DEFAULT_MIME_TYPE);
}

fn test_format_content_type() {
    var buf: u8[..320] = [];
    assert(mime_format_content_type(buf, "text/html"));
    assert(buf[..] == "text/html; charset=utf-8");

    assert(mime_format_content_type(buf, "TEXT/PLAIN", "iso-8859-1"));
    assert(buf[..] == "TEXT/PLAIN; charset=iso-8859-1");

    assert(!mime_format_content_type(buf, "text/plain", ""));
    assert(buf[..] == "text/plain");

    assert(!mime_format_content_type(buf, "text/plain; charset=iso-8859-1"));
    assert(buf[..] == "text/plain; charset=iso-8859-1");

    assert(!mime_format_content_type(buf, "application/json"));
    assert(buf[..] == "application/json");
}

fn::main() {
    silly::test_default_entries_sorted();
    silly::test_default_attributes();
    silly::test_normalize_extension();
    silly::test_mime_map_lifecycle();
    silly::test_extract_extension();
    silly::test_lookup_vs_linear_scan();
    silly::test_format_content_type();
    print("mime_database_test: PASSED\n");
}
