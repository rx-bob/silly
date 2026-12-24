namespace silly;

import src.observability.access_log.types;
import src.policy.request_env.request_env_types;
import src.policy.request_env.request_env_view;

struct AccessRecordSpec {
    plan: AccessLogPlan,
    id: i64,
    duration: i64,
    request_env: RequestEnvView = RequestEnvView {
    },
}

fn access_record_spec(plan: AccessLogPlan, id: i64, duration: i64,
    request_env: RequestEnvView) -> AccessRecordSpec {
        return AccessRecordSpec {
            plan: plan,
            id: id,
            duration: duration,
            request_env: request_env,
        };
    }

fn resolve_access_request_env<D>(driver: D&, leaf: i64, fields_mask: i64) -> RequestEnvView {
    if (fields_mask & ACCESS_CAP_ENV_VARS) == 0 {
        return RequestEnvView {
        };
    }
    return request_env_view(driver, leaf);
}
