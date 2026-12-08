namespace standalone;

import silly from "../../..";

extern fn silly_acme_token_names(dir: i32, names: u8[:]) -> i64;

extern fn silly_acme_token_content(dir: i32, name: const u8[:], bytes: u8[:], output: i32[:], only_private: i32) -> i64;

extern fn silly_acme_publish_token(fd: i32) -> i64;

extern fn silly_acme_remove_token(dir: i32, name: const u8[:], fd: i32) -> i64;

fn acme_base64url(text: u8[:]) -> bool {
    for byte in text {
        if !(byte >= 'A' && byte <= 'Z') && !(byte >= 'a' && byte <= 'z')
            && !(byte >= '0' && byte <= '9') && byte != '_' && byte != '-' {
            return false;
        }
    }
    return true;
}

fn update_loader_tokens(dir: i32, remove: bool) {
    var names: u8[4096] = [0; 4096];
    let count = silly_acme_token_names(dir, names);
    if count <= 0 {
        return;
    }
    var start: i64 = 0;
    for end in count {
        if names[end] != 0 {
            continue;
        }
        let name = names[start..end];
        start = end + 1;
        if name.len < 22 || name.len > 255 || !acme_base64url(name) {
            continue;
        }
        var body: u8[300] = [0; 300];
        var opened: i32[1] = [-1];
        let length = silly_acme_token_content(dir, name, body, opened, if remove {
                0
            } else {
                1
            });
        if length > 0 {
            var fd = silly_transport::Descriptor {
                fd: opened[0]
            };
            if length == name.len + 44 && body[..name.len] == name && body[name.len] == '.'
                && acme_base64url(body[name.len + 1..length]) {
                if remove {
                    silly_acme_remove_token(dir, name, fd.fd);
                } else {
                    silly_acme_publish_token(fd.fd);
                }
            }
            silly_transport::close(fd);
        }
    }
}
