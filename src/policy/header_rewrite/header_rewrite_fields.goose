namespace silly;

import .cookie_filter;
import .header_rewrite;
import .header_rewrite_types;
import src.http.core.http_headers;
import src.http.response.http_writer;
import src.limits;
import src.policy.expiry.expiry_headers;
import src.policy.request_env.request_env_types;
import src.request.headers.headers;
import src.response.response;

root struct HeaderRewriteStage {
    fields: HeaderField[>..] = [],
    bytes: u8[>..] = [],
    limits: Limits,
    trailer_count: i64,
}

enum HeaderRewriteSource {
    Input,
    Plan,
    Scratch,
}

struct HeaderRewriteOperand {
    source: HeaderRewriteSource = HeaderRewriteSource.Input,
    start: i64 = 0,
    bytes: i64 = 0,
}

struct HeaderRewriteField {
    name: HeaderRewriteOperand = HeaderRewriteOperand {
    },
    value: HeaderRewriteOperand = HeaderRewriteOperand {
    },
}

struct HeaderRewriteSources {
    input: const u8[:],
    plan: const u8[:],
}

root struct HeaderRewriteWork {
    fields: HeaderRewriteField[>..] = [],
    scratch: u8[>..] = [],
    limits: Limits,
    trailer_count: i64,
    trailer_bytes: i64 = 0,
    live_count: i64 = 0,
}

fn rewrite_operand(source: HeaderRewriteSource, start: i64, bytes: i64) -> HeaderRewriteOperand {
    return HeaderRewriteOperand {
        source: source,
        start: start,
        bytes: bytes
    };
}

fn rewrite_operand_bytes(sources: HeaderRewriteSources, scratch: u8[:],
    operand: HeaderRewriteOperand) -> const u8[:] {
        let bytes = match operand.source {
            Input => sources.input,
            Plan => sources.plan,
            Scratch => scratch,
        };
        return bytes[operand.start..operand.start + operand.bytes];
    }

fn rewrite_field_view(sources: HeaderRewriteSources, scratch: u8[:], field: HeaderRewriteField) -> HeaderView {
    return HeaderView {
        name: rewrite_operand_bytes(sources, scratch, field.name),
        value: rewrite_operand_bytes(sources, scratch, field.value),
    };
}

fn header_rewrite_token(list: u8[:], wanted: u8[:]) -> bool {
    var start: i64 = 0;
    for end in list.len + 1 {
        if end < list.len && list[end] != ',' {
            continue;
        }
        if header_name_equal(trim_http_space(list[start..end]), wanted) {
            return true;
        }
        start = end + 1;
    }
    return false;
}

fn rewrite_fits(name: i64, value: i64, available: i64, line_limit: i64) -> bool {
    let line = line_limit - 4;
    return name <= available && value <= available - name && name <= line && value <= line - name;
}

fn rewrite_stage_input(work: HeaderRewriteWork&, fields: HeaderField[:], bytes: u8[:]) -> ResponseError {
    if !valid(work.limits) || work.trailer_count < 0 || work.trailer_count > fields.len {
        return ResponseError.InvalidLimits;
    }
    if fields.len > work.limits.header_count_max {
        return ResponseError.HeaderCountLimit;
    }
    if bytes.len > work.limits.header_bytes_max {
        return ResponseError.HeaderBytesLimit;
    }
    var used: i64 = 0;
    let heads = fields.len - work.trailer_count;
    for index in fields.len {
        var field = fields[index];
        if index >= heads && field.value_bytes == -1 {
            field.value_bytes = 0;
        }
        if !valid_response_offsets(field, bytes.len) {
            return ResponseError.InvalidHeader;
        }
        let name = bytes[field.name_start..field.name_start + field.name_bytes];
        let value = bytes[field.value_start..field.value_start + field.value_bytes];
        if !valid_header_name(name) || !valid_header_value(value) {
            return ResponseError.InvalidHeader;
        }
        if !rewrite_fits(name.len, value.len, work.limits.header_bytes_max - used, work.limits.header_line_bytes_max) {
            return ResponseError.HeaderBytesLimit;
        }
        let count = name.len + value.len;
        used += count;
        if index < heads {
            work.fields.push(HeaderRewriteField {
                name: rewrite_operand(HeaderRewriteSource.Input, field.name_start, field.name_bytes),
                value: rewrite_operand(HeaderRewriteSource.Input, field.value_start, field.value_bytes),
            });
            work.live_count += 1;
        } else {
            work.trailer_bytes += count;
        }
    }
    return ResponseError.None;
}

fn rewrite_validate_live(work: HeaderRewriteWork&) -> ResponseError {
    if work.live_count > work.limits.header_count_max - work.trailer_count {
        return ResponseError.HeaderCountLimit;
    }
    var used = work.trailer_bytes;
    for field in work.fields[..work.live_count] {
        if !rewrite_fits(field.name.bytes, field.value.bytes, work.limits.header_bytes_max - used,
            work.limits.header_line_bytes_max) {
                return ResponseError.HeaderBytesLimit;
            }
        used += field.name.bytes + field.value.bytes;
    }
    return ResponseError.None;
}

fn rewrite_first(work: HeaderRewriteWork&, sources: HeaderRewriteSources, name: u8[:]) -> i64 {
    for index in work.live_count {
        let field = work.fields[index];
        if header_name_equal(rewrite_operand_bytes(sources, work.scratch, field.name), name) {
            return index;
        }
    }
    return -1;
}

fn rewrite_remove(work: HeaderRewriteWork&, sources: HeaderRewriteSources, name: u8[:],
    retain: bool, policy: HeaderRewritePolicy = HeaderRewritePolicy.Response) {
        var next: i64 = 0;
        for index in work.live_count {
            let field = work.fields[index];
            let field_name = rewrite_operand_bytes(sources, work.scratch, field.name);
            let keep = if retain {
                header_rewrite_protected_for(field_name, policy) || header_rewrite_token(name, field_name)
            } else {
                !header_name_equal(field_name, name)
            };
            if keep {
                work.fields[next] = field;
                next += 1;
            }
        }
        work.live_count = next;
    }

fn rewrite_add(work: HeaderRewriteWork&, command: HeaderRewriteCommand) -> ResponseError {
    if work.live_count >= work.limits.header_count_max - work.trailer_count {
        return ResponseError.HeaderCountLimit;
    }
    let field = HeaderRewriteField {
        name: rewrite_operand(HeaderRewriteSource.Plan, command.name_start, command.name_bytes),
        value: rewrite_operand(HeaderRewriteSource.Plan, command.value_start, command.value_bytes),
    };
    if work.live_count == work.fields.len {
        work.fields.push(field);
    } else {
        work.fields[work.live_count] = field;
    }
    work.live_count += 1;
    return ResponseError.None;
}

fn rewrite_join(work: HeaderRewriteWork&, sources: HeaderRewriteSources, index: i64,
    command: HeaderRewriteCommand) -> ResponseError {
        var field = work.fields[index];
        let limit = work.limits.header_bytes_max;
        let separator = if field.value.bytes == 0 {
            0
        } else {
            2
        };
        if field.value.bytes > limit || separator > limit - field.value.bytes
            || command.value_bytes > limit - field.value.bytes - separator {
                return ResponseError.HeaderBytesLimit;
        }
        let length = field.value.bytes + separator + command.value_bytes;
        if work.scratch.len > 9223372036854775807 - length {
            return ResponseError.HeaderBytesLimit;
        }
        let start = work.scratch.len;
        if field.value.bytes == 0 {
            field.value = rewrite_operand(HeaderRewriteSource.Plan, command.value_start, command.value_bytes);
        } else {
            var joined: u8[..] = [..length];
            joined.append(rewrite_operand_bytes(sources, work.scratch, field.value));
            joined.append(", ");
            joined.append(sources.plan[command.value_start..command.value_start + command.value_bytes]);
            work.scratch.append(joined);
            field.value = rewrite_operand(HeaderRewriteSource.Scratch, start, length);
        }
        work.fields[index] = field;
        return ResponseError.None;
    }

fn rewrite_command_allowed(command: HeaderRewriteCommand, name: u8[:],
    policy: HeaderRewritePolicy) -> ResponseError {
        if command.operation == HeaderRewrite.Expires || is_env_rewrite_op(command.operation) {
            return ResponseError.InvalidHeader;
        }
        if command.operation == HeaderRewrite.CookieUnset
            || command.operation == HeaderRewrite.CookieUnsetUnless {
                if policy != HeaderRewritePolicy.UpstreamRequest
                    || !header_rewrite_token_list_valid(name, policy, true) {
                        return ResponseError.InvalidHeader;
                }
                return ResponseError.None;
        }
        if command.operation == HeaderRewrite.UnsetUnless {
            if !header_rewrite_token_list_valid(name, policy, false) {
                return ResponseError.InvalidHeader;
            }
            return ResponseError.None;
        }
        if !header_rewrite_name_valid(name, policy) {
            return ResponseError.InvalidHeader;
        }
        return ResponseError.None;
    }

fn rewrite_step(work: HeaderRewriteWork&, sources: HeaderRewriteSources,
    command: HeaderRewriteCommand,
    policy: HeaderRewritePolicy = HeaderRewritePolicy.Response) -> ResponseError {
        let name = sources.plan[command.name_start..command.name_start + command.name_bytes];
        let value = sources.plan[command.value_start..command.value_start + command.value_bytes];
        let allowed = rewrite_command_allowed(command, name, policy);
        if allowed != ResponseError.None {
            return allowed;
        }
        if command.operation == HeaderRewrite.CookieUnset
            || command.operation == HeaderRewrite.CookieUnsetUnless {
                return cookie_filter_work(work, sources, name,
                    command.operation == HeaderRewrite.CookieUnsetUnless);
        }
        if command.operation == HeaderRewrite.Unset || command.operation == HeaderRewrite.UnsetUnless {
            rewrite_remove(work, sources, name, command.operation == HeaderRewrite.UnsetUnless, policy);
            return ResponseError.None;
        }
        if command.operation == HeaderRewrite.Set {
            rewrite_remove(work, sources, name, false);
            return rewrite_add(work, command);
        }
        if command.operation == HeaderRewrite.Add {
            return rewrite_add(work, command);
        }
        let index = rewrite_first(work, sources, name);
        if index < 0 {
            return rewrite_add(work, command);
        }
        if command.operation == HeaderRewrite.SetIfEmpty {
            return ResponseError.None;
        }
        if command.operation == HeaderRewrite.Merge {
            let old = rewrite_operand_bytes(sources, work.scratch, work.fields[index].value);
            if header_rewrite_token(old, value) {
                return ResponseError.None;
            }
        }
        return rewrite_join(work, sources, index, command);
    }

fn rewrite_run(work: HeaderRewriteWork&, sources: HeaderRewriteSources,
    commands: HeaderRewriteCommand[:],
    policy: HeaderRewritePolicy = HeaderRewritePolicy.Response) -> ResponseError {
        for command in commands {
            let offsets = HeaderField {
                name_start: command.name_start,
                name_bytes: command.name_bytes,
                value_start: command.value_start,
                value_bytes: command.value_bytes,
            };
            if !valid_response_offsets(offsets, sources.plan.len) {
                return ResponseError.InvalidHeader;
            }
            let error = rewrite_step(work, sources, command, policy);
            if error != ResponseError.None {
                return error;
            }
            let live_error = rewrite_validate_live(work);
            if live_error != ResponseError.None {
                return live_error;
            }
        }
        return ResponseError.None;
    }

fn rewrite_capture(stage: HeaderRewriteStage&, work: HeaderRewriteWork&,
    sources: HeaderRewriteSources) -> ResponseError {
        let limits = HeaderLimits {
            count_max: stage.limits.header_count_max,
            bytes_max: stage.limits.header_bytes_max,
        };
        for item in work.fields[..work.live_count] {
            let field = rewrite_field_view(sources, work.scratch, item);
            let result = append_header(stage.fields, stage.bytes, field.name, field.value, limits);
            if result != HeaderResult.Ok {
                return header_rewrite_append_error(result);
            }
        }
        return ResponseError.None;
    }

fn rewrite_capture_trailers(stage: HeaderRewriteStage&, fields: HeaderField[:], bytes: u8[:]) -> ResponseError {
    var output: u8[>..] = [];
    var target = Response {
        limits: stage.limits,
        header_fields: stage.fields,
        header_bytes: stage.bytes,
        output: output,
        phase: ResponsePhase.Preparing,
        ..
    };
    let error = copy_response_trailers(target, fields, bytes);
    stage.trailer_count = target.trailer_count;
    return error;
}

fn apply_header_rewrite(response: Response&, program: HeaderRewriteProgram) -> ResponseError {
    if program.commands.len == 0 {
        return ResponseError.None;
    }
    if response.phase != ResponsePhase.Preparing && response.phase != ResponsePhase.Prepared {
        return ResponseError.InvalidState;
    }
    var commands = program.commands;
    if commands[0].operation == HeaderRewrite.Expires {
        let expiry_err = apply_expiry_command(response, program.bytes, commands[0]);
        if expiry_err != ResponseError.None {
            return expiry_err;
        }
        commands = commands[1..];
        if commands.len == 0 {
            return ResponseError.None;
        }
    }
    var work = HeaderRewriteWork {
        limits: response.limits,
        trailer_count: response.trailer_count,
        ..
    };
    let input = rewrite_stage_input(work, response.header_fields, response.header_bytes);
    if input != ResponseError.None {
        return input;
    }
    let sources = HeaderRewriteSources {
        input: response.header_bytes,
        plan: program.bytes
    };
    let error = rewrite_run(work, sources, commands);
    if error != ResponseError.None {
        return error;
    }
    var stage = HeaderRewriteStage {
        limits: response.limits,
        trailer_count: 0,
        ..
    };
    let captured = rewrite_capture(stage, work, sources);
    if captured != ResponseError.None {
        return captured;
    }
    let trailers = rewrite_capture_trailers(stage,
        response.header_fields[response_head_count(response)..], response.header_bytes);
    if trailers != ResponseError.None {
        return trailers;
    }
    response.header_fields.clear();
    response.header_fields.append(stage.fields);
    response.header_bytes.clear();
    response.header_bytes.append(stage.bytes);
    response.trailer_count = stage.trailer_count;
    return ResponseError.None;
}

fn rewrite_informational_stage(stage: HeaderRewriteStage&, fields: HeaderView[:],
    program: HeaderRewriteProgram) -> ResponseError {
        var input_fields: HeaderField[>..] = [];
        var input_bytes: u8[>..] = [];
        for field in fields {
            let result = append_header(input_fields, input_bytes, field.name, field.value, HeaderLimits {
                count_max: stage.limits.header_count_max,
                bytes_max: stage.limits.header_bytes_max,
            });
            if result != HeaderResult.Ok {
                return header_rewrite_append_error(result);
            }
        }
        var work = HeaderRewriteWork {
            limits: stage.limits,
            trailer_count: 0,
            ..
        };
        let input = rewrite_stage_input(work, input_fields, input_bytes);
        if input != ResponseError.None {
            return input;
        }
        let sources = HeaderRewriteSources {
            input: input_bytes,
            plan: program.bytes
        };
        let error = rewrite_run(work, sources, program.commands);
        if error != ResponseError.None {
            return error;
        }
        return rewrite_capture(stage, work, sources);
    }

fn header_rewrite_append_error(result: HeaderResult) -> ResponseError {
    return match result {
        Ok => ResponseError.None,
        CountLimit => ResponseError.HeaderCountLimit,
        BytesLimit => ResponseError.HeaderBytesLimit,
        InvalidLimits => ResponseError.InvalidLimits,
        _ => ResponseError.InvalidHeader,
    };
}
