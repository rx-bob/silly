namespace silly;

import.cors_metadata;
import.response_policy_types;
import src.request.headers.headers;
import src.response.response;

fn apply_response_policy(response: Response&, policy: ResponsePolicyState) -> ResponseError {
    let method_not_allowed = policy.method_not_allowed;
    let allow: u8[..512] = policy.allow;
    let error = apply_cors(response, policy.cors);
    if error != ResponseError.None {
        return error;
    }
    if !method_not_allowed || response.status != 405 {
        return ResponseError.None;
    }
    let existing = policy_allow_fields(response, allow);
    if existing < 0 {
        return fail_response(response, ResponseError.InvalidHeader);
    }
    if existing == 0 {
        return add_header(response, "Allow", allow);
    }
    return ResponseError.None;
}

fn policy_allow_fields(response: Response&, value: u8[:]) -> i64 {
    var count: i64 = 0;
    for index in response_head_count(response) {
        let field = header_view(response.header_fields, response.header_bytes, index);
        if header_name_equal(field.name, "Allow") {
            if field.value != value || count > 0 {
                return -1;
            }
            count += 1;
        }
    }
    return count;
}
