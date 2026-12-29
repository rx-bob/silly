namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";

const CGI_HEAD_BUF_MAX: i64 = 16384;

struct CgiHeaderDetector {
    head_buf: u8[..CGI_HEAD_BUF_MAX] = [],
    headers_complete: bool = false,
    overflowed: bool = false,
}

fn cgi_head_has_terminator(buf: const u8[:]) -> bool {
    var i: i64 = 0;
    while i + 1 < buf.len {
        if buf[i] == 10 && buf[i + 1] == 10 {
            return true;
        }
        if i + 3 < buf.len && buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10 {
            return true;
        }
        i += 1;
    }
    return false;
}

fn cgi_head_feed(det: CgiHeaderDetector&, chunk: const u8[:]) -> bool {
    if det.headers_complete {
        return true;
    }
    if det.head_buf.len + chunk.len > CGI_HEAD_BUF_MAX {
        det.overflowed = true;
        return false;
    }
    for b in chunk {
        det.head_buf.push(b);
    }
    if cgi_head_has_terminator(det.head_buf[..]) {
        det.headers_complete = true;
    }
    return true;
}

fn cgi_write_error_response(
    out: u8[..silly::FCGI_PARAMS_BUF_MAX]&,
    req_id: u16,
    status_code: i32
) -> bool {
    let payload: const u8[:] = if status_code == 403 {
        "Status: 403 Forbidden\r\nContent-Type: text/plain\r\n\r\n403 Forbidden\n"
    } else if status_code == 404 {
        "Status: 404 Not Found\r\nContent-Type: text/plain\r\n\r\n404 Not Found\n"
    } else if status_code == 500 {
        "Status: 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n500 Internal Server Error\n"
    } else {
        "Status: 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\n502 Bad Gateway\n"
    };
    if !silly::fcgi_write_stdout_record(out, req_id, payload) {
        return false;
    }
    let empty: const u8[:] = "";
    if !silly::fcgi_write_stdout_record(out, req_id, empty) {
        return false;
    }
    return silly::fcgi_write_end_request(out, req_id, status_code, silly::FCGI_REQUEST_COMPLETE);
}
