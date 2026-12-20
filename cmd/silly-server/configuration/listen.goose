namespace standalone;

import silly from "../../..";

import config;
import configuration.acme;
import configuration.members;
import configuration.ocsp;
import configuration.types;
import configuration.unix_listener;
import yaml.reader;

fn read_port(doc: YamlDocument&, id: i64) -> i32 {
    let number = read_bounded_decimal(doc, id, 65535);
    if number < 0 {
        return 0;
    }
    return number as i32;
}

fn read_resource<Buffer>(doc: YamlDocument&, id: i64, output: Buffer&) -> bool {
    return is_string(doc, id) && resolve_config_path(output, config_dir(yaml_source(doc, id)), yaml_text(doc, id));
}

fn read_tcp_listener(doc: YamlDocument&, id: i64, config: Config&) -> bool {
    if !allowed_members(doc, id, ["type", "host", "port", "ssl", "proxy-protocol"]) {
        return false;
    }
    let address = member(doc, id, "host");
    if address >= 0 {
        config.has_address = true;
        if !is_string(doc, address) || !copy_bounded(config.address, yaml_text(doc, address), ADDRESS_BYTES_MAX)
            || !valid_listen_host(config.address) {
                return false;
        }
    }
    config.port = read_port(doc, member(doc, id, "port"));
    return config.port > 0;
}

fn read_proxy_protocol(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    let pp = member(doc, id, "proxy-protocol");
    if pp < 0 {
        config.proxy_protocol = false;
        return true;
    }
    if !is_string(doc, pp) {
        return compile_error(result, doc, pp, "listen.proxy-protocol requires ON or OFF");
    }
    let value = yaml_text(doc, pp);
    if silly::header_name_equal(value, "ON") {
        config.proxy_protocol = true;
        return true;
    }
    if silly::header_name_equal(value, "OFF") {
        config.proxy_protocol = false;
        return true;
    }
    return compile_error(result, doc, pp, "listen.proxy-protocol requires ON or OFF");
}

fn read_listener(doc: YamlDocument&, id: i64, config: Config&, result: ConfigResult&) -> bool {
    if is_scalar(doc, id) {
        config.port = read_port(doc, id);
        return config.port > 0 || compile_error(result, doc, id, "listen requires a numeric port");
    }
    let kind = member(doc, id, "type");
    if kind >= 0 {
        if !is_string(doc, kind) {
            return compile_error(result, doc, kind, "listen.type requires tcp, unix, or quic");
        }
        let name = yaml_text(doc, kind);
        if name == "unix" {
            config.listen_kind = ListenKind.Unix;
        } else if name == "quic" {
            config.listen_kind = ListenKind.Quic;
        } else if name != "tcp" {
            return compile_error(result, doc, kind, "listen.type requires tcp, unix, or quic");
        }
    }
    if config.listen_kind == ListenKind.Unix {
        if !read_unix_listener(doc, id, config, result) {
            return false;
        }
    } else if !read_tcp_listener(doc, id, config) {
        return compile_error(result, doc, id, "TCP/QUIC listen requires a valid host and numeric port");
    }
    if !read_proxy_protocol(doc, id, config, result) {
        return false;
    }
    if config.listen_kind == ListenKind.Quic && config.proxy_protocol {
        return compile_error(result, doc, id, "listen.proxy-protocol is not supported on quic listeners");
    }
    let tls = member(doc, id, "ssl");
    if tls < 0 {
        if config.listen_kind == ListenKind.Quic {
            return compile_error(result, doc, id, "quic listen requires ssl certificate-file and key-file");
        }
        return true;
    }
    config.tls_enabled = true;
    config.tls_mark = config_mark(doc, tls);
    if !allowed_members(doc, tls, ["certificate-file", "key-file", "max-tickets",
        "ocsp-update-interval", "ocsp-max-failures", "ocsp-update-cmd"]) {
            return compile_error(result, doc, tls, "listen.ssl requires a supported TLS mapping");
        }
    if !read_ocsp_settings(doc, tls, config.ocsp, result) {
        return false;
    }
    let cap = member(doc, tls, "max-tickets");
    if cap >= 0 {
        config.max_tickets = read_bounded_decimal(doc, cap, 16);
        if config.max_tickets < 0 {
            return compile_error(result, doc, cap, "listen.ssl.max-tickets requires an integer from 0 through 16");
        }
    }
    let chain = member(doc, tls, "certificate-file");
    let key = member(doc, tls, "key-file");
    if chain < 0 && key < 0 {
        if config.listen_kind == ListenKind.Quic {
            return compile_error(result, doc, tls, "quic listen requires ssl certificate-file and key-file");
        }
        return true;
    }
    let valid = read_resource(doc, chain, config.tls_chain_path)
        && read_resource(doc, key, config.tls_key_path);
    return valid || compile_error(result, doc, tls, "listen.ssl requires certificate-file and key-file");
}

fn equivalent_listener(a: Config&, b: Config&) -> bool {
    return a.listen_kind == b.listen_kind && a.unix_path == b.unix_path && a.unix_owner == b.unix_owner
        && a.unix_group == b.unix_group && a.unix_permission == b.unix_permission && a.address == b.address
        && a.port == b.port && a.tls_enabled == b.tls_enabled && a.proxy_protocol == b.proxy_protocol
        && a.max_tickets == b.max_tickets
        && (a.acme.mark.source >= 0 || (a.tls_chain_path == b.tls_chain_path && a.tls_key_path == b.tls_key_path));
}

fn apply_quic_fields(doc: YamlDocument&, id: i64, config: Config&, candidate: Config&) {
    config.quic_enabled = true;
    config.quic_address = candidate.address;
    config.quic_port = candidate.port;
    config.quic_tls_chain_path = candidate.tls_chain_path;
    config.quic_tls_key_path = candidate.tls_key_path;
    config.quic_mark = config_mark(doc, id);
}

fn apply_listener(doc: YamlDocument&, id: i64, config: Config&, host: HostConfig&, candidate: Config&,
    result: ConfigResult&) -> bool {
        if candidate.tls_enabled && candidate.tls_chain_path.len == 0 {
            let tls = member(doc, id, "ssl");
            if config.acme.mark.source < 0 || candidate.listen_kind != ListenKind.Tcp || host.name.len == 0 {
                return compile_error(result, doc, tls,
                    "empty listen.ssl requires host-level TCP listen and global acme");
            }
            if !read_acme_name(host, candidate.port) || config.acme.challenge_port == candidate.port {
                return compile_error(result, doc, tls,
                    "ACME requires an exact DNS hostname and distinct HTTP and TLS ports");
            }
            config.acme.enabled = true;
        } else {
            host.tls_chain_path = candidate.tls_chain_path;
            host.tls_key_path = candidate.tls_key_path;
        }
        host.ocsp = candidate.ocsp;
        if config.has_listener {
            if config.acme.mark.source < 0 && !ocsp_policy_equal(config.ocsp, candidate.ocsp) {
                return compile_error(result, doc, id, "shared TLS certificate requires compatible OCSP policy");
            }
            return equivalent_listener(config, candidate)
                || compile_error(result, doc, id, "host requires a compatible listener");
        }
        config.has_listener = true;
        config.listen_kind = candidate.listen_kind;
        config.unix_path = candidate.unix_path;
        config.unix_path_mark = candidate.unix_path_mark;
        config.unix_owner = candidate.unix_owner;
        config.unix_owner_mark = candidate.unix_owner_mark;
        config.unix_group = candidate.unix_group;
        config.unix_group_mark = candidate.unix_group_mark;
        config.unix_permission = candidate.unix_permission;
        config.unix_permission_mark = candidate.unix_permission_mark;
        config.has_address = candidate.has_address;
        config.listen_mark = config_mark(doc, id);
        config.address = candidate.address;
        config.port = candidate.port;
        config.tls_enabled = candidate.tls_enabled;
        config.proxy_protocol = candidate.proxy_protocol;
        config.max_tickets = candidate.max_tickets;
        config.ocsp = candidate.ocsp;
        config.tls_mark = candidate.tls_mark;
        config.tls_chain_path = candidate.tls_chain_path;
        config.tls_key_path = candidate.tls_key_path;
        if candidate.listen_kind == ListenKind.Quic {
            apply_quic_fields(doc, id, config, candidate);
        }
        return true;
    }

fn merge_listener_sequence(doc: YamlDocument&, id: i64, config: Config&, host: HostConfig&,
    result: ConfigResult&) -> bool {
        var edge = doc.nodes[id].first;
        if edge < 0 {
            return compile_error(result, doc, id, "listen sequence requires at least one listener");
        }
        var has_tcp = false;
        var has_quic = false;
        var tcp_item = -1;
        var quic_item = -1;
        var tcp_cand = Config {
        };
        var quic_cand = Config {
        };
        while edge >= 0 {
            let item = doc.edges[edge].value;
            var cand = Config {
            };
            if !read_listener(doc, item, cand, result) {
                return false;
            }
            if cand.listen_kind == ListenKind.Unix {
                return compile_error(result, doc, item, "unix listen cannot be combined in a listen sequence");
            }
            if cand.listen_kind == ListenKind.Quic {
                if has_quic {
                    return compile_error(result, doc, item, "duplicate quic listener in listen sequence");
                }
                has_quic = true;
                quic_item = item;
                if !read_listener(doc, item, quic_cand, result) {
                    return false;
                }
            } else {
                if has_tcp {
                    return compile_error(result, doc, item, "duplicate tcp listener in listen sequence");
                }
                has_tcp = true;
                tcp_item = item;
                if !read_listener(doc, item, tcp_cand, result) {
                    return false;
                }
            }
            edge = doc.edges[edge].next;
        }
        if has_tcp && has_quic {
            if tcp_cand.port != quic_cand.port {
                return compile_error(result, doc, quic_item, "paired tcp and quic listeners must use the same port");
            }
            if !tcp_cand.tls_enabled {
                return compile_error(result, doc, tcp_item, "paired tcp and quic listeners require ssl on tcp");
            }
            if tcp_cand.address != quic_cand.address {
                return compile_error(result, doc, quic_item, "paired tcp and quic listeners must use the same host");
            }
        }
        if has_tcp && !apply_listener(doc, tcp_item, config, host, tcp_cand, result) {
            return false;
        }
        if !has_tcp && has_quic && !apply_listener(doc, quic_item, config, host, quic_cand, result) {
            return false;
        }
        if has_quic {
            apply_quic_fields(doc, quic_item, config, quic_cand);
        }
        return true;
    }

fn merge_listener(doc: YamlDocument&, id: i64, config: Config&, host: HostConfig&, result: ConfigResult&) -> bool {
    if is_sequence(doc, id) {
        return merge_listener_sequence(doc, id, config, host, result);
    }
    var candidate = Config {
    };
    if !read_listener(doc, id, candidate, result) {
        return false;
    }
    return apply_listener(doc, id, config, host, candidate, result);
}

fn valid_listen_host(host: const u8[:]) -> bool {
    if silly_transport::valid_numeric_address(host) {
        return true;
    }
    var label = 0;
    var numeric = true;
    for index in host.len {
        let byte = host[index];
        if byte != '.' && (byte < '0' || byte > '9') {
            numeric = false;
        }
        if byte == '.' {
            if label == 0 || host[index - 1] == '-' {
                return false;
            }
            label = 0;
        } else {
            let alnum = (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z')
                || (byte >= '0' && byte <= '9');
            if !alnum && (byte != '-' || label == 0) {
                return false;
            }
            label += 1;
            if label > 63 {
                return false;
            }
        }
    }
    return !numeric && host.len > 0 && host[host.len - 1] != '-';
}
