namespace silly;

import std;

import src.http2.hpack.hpack;
import src.observability.access_log.telemetry;
import src.policy.dos_detector.dos_types;
import src.policy.header_rewrite.header_rewrite;
import src.policy.header_rewrite.header_rewrite_fields;
import src.policy.request_env.request_env_types;
import src.routing.redirect.redirect_types;
import src.tunnel.connect.connect_dialer_types;

enum SendInformational {
    ExceptH1,
    All,
    None,
}

enum InformationalResult {
    Accepted,
    Suppressed,
    Invalid,
    Limit,
    Inactive,
}

const INFORMATIONAL_BLOCKS_MAX = 8;
const INFORMATIONAL_BYTES_MAX = 32768;

let EMPTY_INFORMATIONAL_STORAGE: u8[0] = [];
const EMPTY_INFORMATIONAL_FIELDS: HeaderField[0] = [];
const EMPTY_INFORMATIONAL_VIEWS: HeaderView[0] = [];

struct InformationalOutput {
    sent: i64 = 0,
    blocks: i64 = 0,
    cap: i64 = 0,
    count_max: i64 = 128,
    bytes_max: i64 = INFORMATIONAL_BYTES_MAX,
    line_max: i64 = INFORMATIONAL_BYTES_MAX,
    policy: SendInformational = SendInformational.None,
    minor: i32 = 0,
    http2: bool = false,
    checked: bool = false,
    eligible: bool = false,
    automatic_early_attempted: bool = false,
    peer_limit: i64 = 0,
    ends: i64[INFORMATIONAL_BLOCKS_MAX] = [0; INFORMATIONAL_BLOCKS_MAX],
    list_sizes: i64[INFORMATIONAL_BLOCKS_MAX] = [0; INFORMATIONAL_BLOCKS_MAX],
    scheduled: i64 = 0,
    block_index: i64 = 0,
    configured_start: i64 = 0,
    configured_count: i64 = 0,
    lane_wake: i32 = -1,
    lane_key: TransferKey = TransferKey {
        owner: -1,
        slot: -1,
        connection_generation: 0,
        request_generation: 0
    },
    used: i64 = 0,
}

struct InformationalOffer {
    state: InformationalOutput&,
    bytes: u8[:],
    configured_fields: const HeaderField[:] = EMPTY_INFORMATIONAL_FIELDS,
    configured_bytes: const u8[:] = "",
    rewrite_early: HeaderRewriteProgram = HeaderRewriteProgram {
    },
    access_env: AccessEnvVars? = null,
    informational_active: bool = true,
    request_env: RequestEnvView = RequestEnvView {
    },
    redirect_slot: InternalRedirectSlot? = null,
    orig_target: const u8[:] = "",
    orig_host: const u8[:] = "",
    delegated_host: const u8[:] = "",
    skip_acl: bool = false,
    skip_auth: bool = false,
    skip_dos: bool = false,
    dos_now_ms: i64 = -1,
    dos_tables: DosTableMeta[:] = EMPTY_DOS_TABLES,
    dos_slots: DosSlot[:] = EMPTY_DOS_SLOTS,
    auth_user: u8[..128] = [],
    auth_type: u8[..16] = [],
    access_telemetry_ref: AccessTelemetry? = null,
    connect_dialer: ConnectDialer? = null,
    connect_now_ms: i64 = -1,
    connect_owner: ConnectOwnerKey = ConnectOwnerKey {
    },
}

fn clone_informational_offer_for_slot(
    offer: InformationalOffer,
    slot: InternalRedirectSlot&
) -> InformationalOffer {
    return InformationalOffer {
        state: offer.state,
        bytes: offer.bytes,
        configured_fields: offer.configured_fields,
        configured_bytes: offer.configured_bytes,
        rewrite_early: offer.rewrite_early,
        access_env: offer.access_env,
        informational_active: offer.informational_active,
        request_env: offer.request_env,
        redirect_slot: slot,
        orig_target: offer.orig_target,
        orig_host: offer.orig_host,
        delegated_host: offer.delegated_host,
        skip_acl: offer.skip_acl,
        skip_auth: offer.skip_auth,
        skip_dos: offer.skip_dos,
        dos_now_ms: offer.dos_now_ms,
        dos_tables: offer.dos_tables,
        dos_slots: offer.dos_slots,
        auth_user: offer.auth_user,
        auth_type: offer.auth_type,
        access_telemetry_ref: offer.access_telemetry_ref,
        connect_dialer: offer.connect_dialer,
        connect_now_ms: offer.connect_now_ms,
        connect_owner: offer.connect_owner,
    };
}

fn informational_eligible(policy: SendInformational, minor: i32, http2: bool, request: Request) -> bool {
    if policy == SendInformational.None || (!http2 && (minor != 1 || policy != SendInformational.All)) {
        return false;
    }
    for field in request.headers {
        if header_name_equal(field.name, "No-Early-Hints") {
            return trim_http_space(field.value) != "1";
        }
    }
    return true;
}

fn informational_valid(fields: HeaderView[:]) -> bool {
    for field in fields {
        if !valid_header_name(field.name) || !valid_header_value(field.value)
            || reserved_framing(field.name) || header_name_equal(field.name, "Keep-Alive")
            || header_name_equal(field.name, "Proxy-Connection") || header_name_equal(field.name, "TE") {
                return false;
        }
    }
    return true;
}

fn informational<A, S>(ctx: Context<A, S> & , status: i32, fields: HeaderView[:]) -> InformationalResult {
    if status < 102 || status > 199 || !informational_valid(fields) {
        return InformationalResult.Invalid;
    }
    if ctx.response.phase != ResponsePhase.Empty {
        return InformationalResult.Inactive;
    }
    let target = ctx.informational_output;
    guard target else {
        return InformationalResult.Inactive;
    }
    if !target.informational_active {
        return InformationalResult.Inactive;
    }
    check_informational_eligibility(target.state, ctx.request);
    return publish_informational(target, status, fields, ctx.response.limits.header_count_max);
}

fn check_informational_eligibility(target: InformationalOutput&, request: Request) {
    if !target.checked {
        target.eligible = informational_eligible(target.policy, target.minor, target.http2, request);
        target.checked = true;
    }
}

fn informational_enabled<A, S>(ctx: Context<A, S> & ) -> bool {
    let target = ctx.informational_output;
    guard target else {
        return false;
    }
    if !target.informational_active {
        return false;
    }
    check_informational_eligibility(target.state, ctx.request);
    return target.state.eligible;
}

fn publish_informational(offer: InformationalOffer&, status: i32, fields: HeaderView[:],
    count_max: i64) -> InformationalResult {
        let target .= offer.state;
        if status < 102 || status > 199 || !informational_valid(fields) {
            return InformationalResult.Invalid;
        }
        let add_count = if status == 103 {
            target.configured_count
        } else {
            0
        };
        let active_early_rewrite = status == 103 && offer.rewrite_early.commands.len > 0;
        if !target.eligible || (status == 103 && fields.len == 0 && add_count == 0 && !active_early_rewrite) {
            return InformationalResult.Suppressed;
        }
        if target.blocks >= INFORMATIONAL_BLOCKS_MAX || fields.len + add_count > min(count_max, target.count_max) {
            return InformationalResult.Limit;
        }
        var combined: HeaderView[>..] = [];
        combined.append(fields);
        for index in add_count {
            let field = offer.configured_fields[target.configured_start + index];
            combined.push(HeaderView {
                name: offer.configured_bytes[field.name_start..field.name_start + field.name_bytes],
                value: offer.configured_bytes[field.value_start..field.value_start + field.value_bytes]
            });
        }
        if status == 103 && offer.rewrite_early.commands.len > 0 {
            let program = offer.rewrite_early;
            let limits = Limits {
                header_count_max: min(count_max, target.count_max),
                header_bytes_max: target.bytes_max,
                header_line_bytes_max: target.line_max,
                header_section_bytes_max: target.bytes_max,
                ..
            };
            var stage = HeaderRewriteStage {
                limits: limits,
                trailer_count: 0,
                ..
            };
            let error = rewrite_informational_stage(stage, combined, program);
            if error != ResponseError.None {
                return if error == ResponseError.InvalidHeader {
                    InformationalResult.Invalid
                } else {
                    InformationalResult.Limit
                };
            }
            var rewritten_views: HeaderView[>..] = [];
            for index in stage.fields.len {
                let field = stage.fields[index];
                rewritten_views.push(HeaderView {
                    name: stage.bytes[field.name_start..field.name_start + field.name_bytes],
                    value: stage.bytes[field.value_start..field.value_start + field.value_bytes],
                });
            }
            if rewritten_views.len == 0 {
                return InformationalResult.Suppressed;
            }
            return encode_informational(offer, status, rewritten_views);
        }
        return encode_informational(offer, status, combined);
    }

fn encode_informational(offer: InformationalOffer&, status: i32, combined: HeaderView[:]) -> InformationalResult {
    let target .= offer.state;
    var field_bytes = 0;
    for field in combined {
        if field.name.len > target.bytes_max - field_bytes
            || field.value.len > target.bytes_max - field_bytes - field.name.len
            || field.name.len + field.value.len + 4 > target.line_max {
                return InformationalResult.Limit;
        }
        field_bytes += field.name.len + field.value.len;
    }
    let capacity = if target.lane_wake >= 0 {
        target.cap
    } else {
        min(target.cap, offer.bytes.len)
    };
    let remaining = capacity - target.used;
    var list_bytes = 0;
    if target.http2 {
        var headers = hpack::HpackFields {
        };
        if !h2_add_response_field(headers, ":status", str(status)) {
            return InformationalResult.Limit;
        }
        for field in combined {
            if !h2_add_response_field(headers, field.name, field.value) {
                return InformationalResult.Limit;
            }
        }
        list_bytes = headers.bytes.len + headers.fields.len * 32;
        var encoded: u8[..H2_HEADER_BLOCK_MAX] = [];
        if hpack::encode(headers, encoded, target.peer_limit) != hpack::HpackResult.Ok || encoded.len > remaining {
            return InformationalResult.Limit;
        }
        retain_encoded_informational(offer, encoded, list_bytes);
    } else {
        var encoded: u8[>..] = [];
        let error = write_informational_head(encoded, status, combined, target.minor, remaining);
        if error != ResponseError.None {
            return InformationalResult.Limit;
        }
        retain_encoded_informational(offer, encoded, list_bytes);
    }
    target.ends[target.blocks] = target.used;
    target.list_sizes[target.blocks] = list_bytes;
    target.blocks += 1;
    return InformationalResult.Accepted;
}

fn retain_encoded_informational(offer: InformationalOffer&, encoded: u8[:], list_bytes: i64) {
    let target .= offer.state;
    if target.lane_wake >= 0 {
        publish_lane_informational(target.lane_key, target.lane_wake, encoded, list_bytes);
    } else {
        copy_server_bytes(offer.bytes[target.used..], encoded);
    }
    target.used += encoded.len;
}

fn early_hints<A, S>(ctx: Context<A, S> & , fields: HeaderView[:]) -> InformationalResult {
    return informational(ctx, 103, fields);
}

fn executing_interim_write_interest(connection: Connection&) -> i32 {
    if connection.phase != ConnectionPhase.Executing || connection.informational.sent == connection.informational.used
        || (connection.tls_operation == 1 && connection.tls_want == silly_transport::WRITE) {
            return 0;
    }
    if connection.tls_operation == 2 && connection.tls_want != 0 {
        return connection.tls_want;
    }
    return silly_transport::WRITE;
}

fn write_pending_informational(connection: Connection&, budget: i64) -> WireWrite {
    let target .= connection.informational;
    var cursor = WireCursor {
        prefix_sent: target.sent
    };
    let parts = WireParts {
        prefix: connection.informational_bytes[..target.used]
    };
    let result = if connection.tls_session == 0 {
        write_wire(connection.socket, cursor, parts, budget)
    } else {
        write_tls_wire(connection, cursor, parts, budget)
    };
    target.sent = cursor.prefix_sent;
    connection.completion.wire_bytes += result.count;
    return result;
}

fn informational(out: ChunkWriter&, status: i32, fields: HeaderView[:]) -> InformationalResult {
    let offer = out.informational_offer;
    guard offer else {
        return InformationalResult.Inactive;
    }
    return publish_informational(offer, status, fields, 128);
}

fn early_hints(out: ChunkWriter&, fields: HeaderView[:]) -> InformationalResult {
    return informational(out, 103, fields);
}
