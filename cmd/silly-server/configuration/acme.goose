namespace standalone;

import silly from "../../..";

import std;

import config;
import configuration.listen;
import configuration.members;
import configuration.ocsp;
import configuration.types;
import yaml.reader;

const ACME_STAGING_DIRECTORY = "https://acme-staging-v02.api.letsencrypt.org/directory";

fn valid_acme_email(text: u8[:]) -> bool {
    let at = find(text, "@");
    if at < 1 || at + 1 >= text.len || find(text[at + 1..], "@") >= 0 {
        return false;
    }
    for byte in text {
        if byte <= 32 || byte == 127 {
            return false;
        }
    }
    return true;
}

fn valid_acme_directory(url: u8[:]) -> bool {
    if !starts_with(url, "https://") {
        return false;
    }
    var end = url.len;
    for i in url.len {
        let byte = url[i];
        if byte <= 32 || byte == 127 || byte == '#' || byte == '\\' {
            return false;
        }
        if i >= 8 && end == url.len && (byte == '/' || byte == '?') {
            end = i;
        }
    }
    var name: u8[255] = [0; 255];
    let authority = silly::parse_request_authority(url[8..end], name);
    return authority.valid && authority.port != 0
        && (authority.ip_literal || valid_listen_host(name[..authority.key_len]));
}

fn read_acme_path<Buffer>(doc: YamlDocument&, id: i64, field: u8[:], output: Buffer&, result: ConfigResult&) -> bool {
    let value = member(doc, id, field);
    return value < 0 || read_resource(doc, value, output)
        || compile_error(result, doc, value, "ACME path must be a nonempty filename within the path limit");
}

fn read_acme(doc: YamlDocument&, acme: AcmeConfig&, result: ConfigResult&) -> bool {
    let id = member(doc, doc.root, "acme");
    if id < 0 {
        return true;
    }
    if !allowed_members(doc, id, ["email", "accept-tos", "state-dir", "directory-url", "directory-ca-file",
        "loader", "challenge-port"]) {
        return compile_error(result, doc, id, "unknown acme setting");
    }
    acme.mark = config_mark(doc, id);
    let email = member(doc, id, "email");
    if !is_string(doc, email) || !valid_acme_email(yaml_text(doc, email))
        || !copy_bounded(acme.email, yaml_text(doc, email), acme.email.cap) {
        return compile_error(result, doc, if email < 0 {
                id
            } else {
                email
            }, "acme.email requires an account email");
    }
    let tos = member(doc, id, "accept-tos");
    if !is_string(doc, tos) || yaml_text(doc, tos) != "YES" {
        return compile_error(result, doc, if tos < 0 {
                id
            } else {
                tos
            }, "acme.accept-tos requires YES");
    }
    let url = member(doc, id, "directory-url");
    if url < 0 {
        acme.directory_url.append(ACME_STAGING_DIRECTORY);
    } else if !is_string(doc, url) || !valid_acme_directory(yaml_text(doc, url))
        || !copy_bounded(acme.directory_url, yaml_text(doc, url), acme.directory_url.cap) {
        return compile_error(result, doc, url, "acme.directory-url requires a bounded HTTPS directory URL");
    }
    let port = member(doc, id, "challenge-port");
    if port >= 0 {
        acme.challenge_port = read_port(doc, port);
        if acme.challenge_port == 0 {
            return compile_error(result, doc, port, "acme.challenge-port requires a port in 1 through 65535");
        }
    }
    if member(doc, id, "state-dir") < 0
        && !resolve_config_path(acme.state_dir, config_dir(yaml_source(doc, id)), "acme-state") {
        return compile_error(result, doc, id, "default acme.state-dir exceeds the path limit");
    }
    return read_acme_path(doc, id, "state-dir", acme.state_dir, result)
        && read_acme_path(doc, id, "directory-ca-file", acme.directory_ca_file, result)
        && read_acme_path(doc, id, "loader", acme.loader, result);
}

fn read_acme_name(host: HostConfig&, port: i32) -> bool {
    var name: u8[253] = [0; 253];
    let pattern = silly::parse_host_binding(host.name, name);
    if !pattern.valid || pattern.ip_literal || pattern.wildcard || (pattern.port >= 0 && pattern.port != port)
        || !valid_listen_host(name[..pattern.key_len]) {
        return false;
    }
    host.acme_name.append(name[..pattern.key_len]);
    return true;
}

fn validate_acme_hosts(doc: YamlDocument&, hosts: i64, config: Config&, result: ConfigResult&) -> bool {
    if config.acme.mark.source < 0 {
        return true;
    }
    var edge = doc.nodes[hosts].first;
    for i in config.hosts.len {
        let host .= config.hosts[i];
        if !config.acme.enabled
            && (host.tls_chain_path != config.tls_chain_path || host.tls_key_path != config.tls_key_path
            || !ocsp_policy_equal(host.ocsp, config.ocsp)) {
            return compile_error(result, doc, doc.edges[edge].key, "host requires a compatible listener");
        }
        var name: u8[255] = [0; 255];
        let pattern = silly::parse_host_binding(host.name, name);
        if pattern.valid && !pattern.wildcard && (pattern.port < 0 || pattern.port == config.port) {
            for j in config.hosts.len {
                let managed .= config.hosts[j].acme_name;
                if j != i && managed.len > 0 && managed == name[..pattern.key_len] {
                    return compile_error(result, doc, doc.edges[edge].key, "ambiguous ACME host identity");
                }
            }
        }
        edge = doc.edges[edge].next;
    }
    return true;
}
