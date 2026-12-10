namespace silly;

import src.files.static.static_file_response;
import src.files.static.static_files_types;
import src.files.static.static_prefix;

fn append_static_media<Buffer>(output: Buffer&, extensions: const StaticExtension[:], path: u8[:]) {
    if extensions.len == 0 {
        output.append(static_mime(path));
        return;
    }
    var suffix: u8[..4096] = [];
    var cursor = 0;
    while cursor < path.len {
        var byte = path[cursor];
        cursor += 1;
        if byte == '%' && cursor + 1 < path.len {
            let high = static_path_hex(path[cursor]);
            let low = static_path_hex(path[cursor + 1]);
            if high >= 0 && low >= 0 {
                byte = (high * 16 + low) as u8;
                cursor += 2;
            }
        }
        if byte == '/' || byte == '.' {
            suffix.clear();
        }
        if byte >= 'A' && byte <= 'Z' {
            byte += 'a' - 'A';
        }
        suffix.push(byte);
    }
    var low = 0;
    var high = extensions.len;
    while low < high {
        let middle = low + (high - low) / 2;
        if extensions[middle].suffix == suffix {
            output.append(extensions[middle].media);
            return;
        }
        if static_suffix_before(extensions[middle].suffix, suffix) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    if extensions[0].suffix.len == 0 {
        output.append(extensions[0].media);
    } else {
        output.append(static_mime(path));
    }
}

fn static_suffix_before(a: const u8[:], b: const u8[:]) -> bool {
    let shared = if a.len < b.len {
        a.len
    } else {
        b.len
    };
    for index in shared {
        if a[index] != b[index] {
            return a[index] < b[index];
        }
    }
    return a.len < b.len;
}
