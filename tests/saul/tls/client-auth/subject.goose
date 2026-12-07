namespace client_auth_subject;

import std;

struct Observation {
    label:  const u8[:],
    action: const u8[:],
    state:  const u8[:],
}

fn observation(row: const u8[:]) -> Observation {
    var first:  i64 = -1;
    var second: i64 = -1;
    for index in row.len {
        if row[index] == '\t' {
            if first < 0 {
                first = index;
            } else {
                second = index;
                break;
            }
        }
    }
    assert(first > 0 && second > first);
    return Observation {
        label:  row[..first],
        action: row[first + 1..second],
        state:  row[second + 1..],
    };
}

fn contains(input: const u8[:], expected: const u8[:]) -> bool {
    if expected.len > input.len {
        return false;
    }
    for start in input.len - expected.len + 1 {
        if input[start..start + expected.len] == expected {
            return true;
        }
    }
    return false;
}

fn corrupt_token(state: const u8[:]) -> u8[>..] {
    let field = "\"verified\":1";
    for start in state.len - field.len + 1 {
        if state[start..start + field.len] == field {
            return str(state[..start], "\"verified\":2", state[start + field.len..]);
        }
    }
    assert(false);
    return [];
}
