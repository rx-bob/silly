namespace informational_subject;

import.h1_subject;
import.h2_subject;
import.policy_subject;

fn trace() -> u8[>..] {
    var output: u8[>..] = [];
    h1_trace(output, false, true);
    h1_trace(output, true, true);
    h1_trace(output, false, false);
    h2_trace(output, false);
    h2_trace(output, true);
    h2_trace(output, false, false);
    policy_matrix(output);
    return output;
}
