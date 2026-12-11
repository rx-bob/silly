namespace standalone;

import tls from "../../../packages/tls";

import config;
import configuration.members;
import configuration.types;
import tls.ocsp;
import yaml.reader;

fn read_ocsp_cap(doc: YamlDocument&, config: Config&, result: ConfigResult&) -> bool {
    let id = member(doc, doc.root, "num-ocsp-updaters");
    if id >= 0 {
        config.ocsp_updaters = read_bounded_decimal(doc, id, 2147483647);
        if config.ocsp_updaters <= 0 {
            return compile_error(result, doc, id, "num-ocsp-updaters requires a positive integer");
        }
    }
    return true;
}

fn read_ocsp_settings(doc: YamlDocument&, ssl: i64, settings: OcspSettings&, result: ConfigResult&) -> bool {
    settings.mark = config_mark(doc, ssl);
    settings.source = yaml_source(doc, ssl);
    let interval = member(doc, ssl, "ocsp-update-interval");
    if interval >= 0 {
        settings.interval_seconds = read_bounded_decimal(doc, interval, 9223372036854775);
        if settings.interval_seconds < 0 {
            return compile_error(result, doc, interval,
                "ocsp-update-interval requires representable nonnegative seconds");
        }
    }
    let failures = member(doc, ssl, "ocsp-max-failures");
    if failures >= 0 {
        settings.max_failures = read_bounded_decimal(doc, failures, 2147483647);
        if settings.max_failures < 0 {
            return compile_error(result, doc, failures, "ocsp-max-failures requires a nonnegative integer");
        }
    }
    let command = member(doc, ssl, "ocsp-update-cmd");
    if command >= 0 {
        settings.mark = config_mark(doc, command);
        settings.source = yaml_source(doc, command);
        if !is_string(doc, command) ||
        !resolve_config_path(settings.command, config_dir(yaml_source(doc, command)), yaml_text(doc, command)) ||
        settings.command.len >= settings.command.cap {
            return compile_error(result, doc, command,
                "ocsp-update-cmd requires a nonempty executable path without NUL");
        }
    }
    return true;
}

fn ocsp_policy_equal(a: OcspSettings, b: OcspSettings) -> bool {
    return a.interval_seconds == b.interval_seconds && a.max_failures == b.max_failures && a.command == b.command;
}

fn ocsp_policy_flag(settings: OcspSettings) -> i64 {
    return if settings.interval_seconds == 0 {
        0
    } else if settings.command.len == 0 {
        1
    } else {
        2
    };
}

fn prepare_ocsp_context(context: i64, policies: OcspSettings[:]) -> i64 {
    var flags: i64[..8] = [];
    var enabled = false;
    for settings in policies {
        let flag = ocsp_policy_flag(settings);
        flags.push(flag);
        enabled = enabled || flag != 0;
    }
    if !enabled {
        return 0;
    }
    return silly_tls::silly_tls_ocsp_context_prepare_policies(context, flags);
}
