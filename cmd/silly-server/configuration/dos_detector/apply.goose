namespace standalone;

import silly from "../../../..";

import config;
import configuration.types;

fn build_dos_detector_config(config: Config&, rule: DosDetectorRuleConfig) -> silly::DosDetectorConfig {
    var cfg = silly::DosDetectorConfig {
        period_ms: rule.period_ms,
        threshold: rule.threshold,
        ban_period_ms: rule.ban_period_ms,
        cache_size: rule.cache_size,
        forwarded: rule.forwarded,
        status_code: rule.status_code,
        retry_after: rule.retry_after,
        headers: [],
        body: [],
    };
    for i in rule.header_count {
        let h = config.dos_detector_headers[rule.header_start + i];
        var spec = silly::DosHeaderSpec {
            name: [],
            value: [],
        };
        spec.name.append(config.dos_detector_bytes[h.name_start..h.name_start + h.name_len]);
        spec.value.append(config.dos_detector_bytes[h.value_start..h.value_start + h.value_len]);
        cfg.headers.push(spec);
    }
    if rule.body_len > 0 {
        cfg.body.append(config.dos_detector_bytes[rule.body_start..rule.body_start + rule.body_len]);
    }
    return cfg;
}

fn apply_dos_detector_rule(scope: silly::Router<Route>&, config: Config&, rule_id: i64) -> ConfigMark {
    if rule_id < 0 || rule_id >= config.dos_detector_configs.len {
        return ConfigMark {
        };
    }
    let rule = config.dos_detector_configs[rule_id];
    if rule.off {
        scope.dos_detector_off();
        return rule.mark;
    }
    scope.dos_detector(build_dos_detector_config(config, rule));
    return rule.mark;
}

fn apply_acl_dos_detector_rule(
    scope: silly::Router<Route>&,
    config: Config&,
    rule_id: i64,
    predicates: const silly::AclPredicateSpec[:],
) -> ConfigMark {
    if rule_id < 0 || rule_id >= config.dos_detector_configs.len {
        return ConfigMark {
        };
    }
    let rule = config.dos_detector_configs[rule_id];
    scope.acl_dos_detector(build_dos_detector_config(config, rule), predicates);
    return rule.mark;
}
