namespace silly;

import src.files.custom_handler.script_split;

const FCGI_VERSION_1: u8 = 1;

const FCGI_BEGIN_REQUEST: u8 = 1;
const FCGI_ABORT_REQUEST: u8 = 2;
const FCGI_END_REQUEST: u8 = 3;
const FCGI_PARAMS: u8 = 4;
const FCGI_STDIN: u8 = 5;
const FCGI_STDOUT: u8 = 6;
const FCGI_STDERR: u8 = 7;
const FCGI_DATA: u8 = 8;
const FCGI_GET_VALUES: u8 = 9;
const FCGI_GET_VALUES_RESULT: u8 = 10;
const FCGI_UNKNOWN_TYPE: u8 = 11;

const FCGI_RESPONDER: u16 = 1;
const FCGI_KEEP_CONN: u8 = 1;

const FCGI_REQUEST_COMPLETE: u8 = 0;
const FCGI_CANT_MPX_CONN: u8 = 1;
const FCGI_OVERLOADED: u8 = 2;
const FCGI_UNKNOWN_ROLE: u8 = 3;

const FCGI_HEADER_LEN: i64 = 8;
const FCGI_RECORD_MAX_PAYLOAD: i64 = 65535;
const FCGI_PARAMS_BUF_MAX: i64 = 65536;
const FCGI_MAX_PARAMS: i64 = 256;

enum FcgiEndpointKind {
    Tcp,
    Unix,
}

struct FastCgiEndpoint {
    kind: FcgiEndpointKind = FcgiEndpointKind.Tcp,
    host: u8[..256] = [],
    port: u16 = 9000,
    unix_path: u8[..108] = [],
    resolved_addr: u8[..64] = [],
}

enum FcgiError {
    None,
    InvalidEndpoint,
    ConnectFailed,
    WriteFailed,
    ReadFailed,
    Timeout,
    ProtocolError,
    ProtocolStatus,
    InvalidHead,
    ParamsLimit,
    BufferLimit,
    ResponseLimit,
    UnknownType,
    Overloaded,
    CantMpxConn,
    UnknownRole,
    Aborted,
}

struct FcgiHeader {
    version: u8 = 1,
    rec_type: u8 = 0,
    request_id: u16 = 1,
    content_length: u16 = 0,
    padding_length: u8 = 0,
    reserved: u8 = 0,
}

enum FcgiParsePhase {
    Header,
    Payload,
    Padding,
    Done,
    Failed,
}

struct FcgiDecoder {
    phase: FcgiParsePhase = FcgiParsePhase.Header,
    header: FcgiHeader = FcgiHeader {
    },
    payload_remaining: i64 = 0,
    padding_remaining: i64 = 0,
    end_seen: bool = false,
    app_status: i32 = 0,
    protocol_status: u8 = 0,
    error: FcgiError = FcgiError.None,
}

struct FcgiHeadParser {
    status_code: i32 = 200,
    headers_done: bool = false,
    line_len: i64 = 0,
    crlf_state: i64 = 0,
}

struct FcgiParamsConfig {
    script_name: const u8[:] = "",
    path_info: const u8[:] = "",
    script_filename: const u8[:] = "",
    document_root: const u8[:] = "",
    server_software: const u8[:] = "silly",
    send_delegated_uri: bool = false,
    orig_target: const u8[:] = "",
    orig_host: const u8[:] = "",
    delegated_host: const u8[:] = "",
    remote_user: const u8[:] = "",
    auth_type: const u8[:] = "",
}

fn fcgi_params_config_from_script(
    res: const ScriptResolution&,
    document_root: const u8[:],
    server_software: const u8[:]
) -> FcgiParamsConfig {
    return FcgiParamsConfig {
        script_name: res.script_name[0..res.script_name.len],
        path_info: res.path_info[0..res.path_info.len],
        script_filename: res.local_path[0..res.local_path.len],
        document_root: document_root,
        server_software: server_software,
    };
}

fn fcgi_name_has_underscore(name: const u8[:]) -> bool {
    for b in name {
        if b == '_' {
            return true;
        }
    }
    return false;
}
