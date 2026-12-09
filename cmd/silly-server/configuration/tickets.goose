namespace standalone;

import config;
import configuration.members;
import configuration.types;
import yaml.reader;

fn ticket_name_matches(value: const u8[:], expected: const u8[:]) -> bool {
    if value.len != expected.len {
        return false;
    }
    for index in value.len {
        var byte = value[index];
        if byte >= 'A' && byte <= 'Z' {
            byte += 32;
        }
        if byte != expected[index] {
            return false;
        }
    }
    return true;
}

fn read_ticket_settings(doc: YamlDocument&, settings: TicketSettings&, result: ConfigResult&) -> bool {
    let id = member(doc, doc.root, "ssl-session-resumption");
    if id < 0 {
        return true;
    }
    if !allowed_members(doc, id, ["mode", "lifetime", "ticket-store", "ticket-file", "ticket-cipher", "ticket-hash"]) {
        return compile_error(result, doc, id, "unsupported ssl-session-resumption setting");
    }
    let mode = member(doc, id, "mode");
    if mode >= 0 {
        let value = yaml_text(doc, mode);
        if !is_string(doc, mode) || (value != "off" && value != "ticket") {
            return compile_error(result, doc, mode, "ssl-session-resumption.mode requires off or ticket");
        }
        settings.enabled = value == "ticket";
    }
    let lifetime = member(doc, id, "lifetime");
    if lifetime >= 0 {
        settings.lifetime_seconds = read_bounded_decimal(doc, lifetime, 604800);
        if settings.lifetime_seconds <= 0 {
            return compile_error(result, doc, lifetime,
                "ssl-session-resumption.lifetime requires 1 through 604800 seconds");
        }
    }
    let cipher = member(doc, id, "ticket-cipher");
    if cipher >= 0 && (!is_string(doc, cipher) || !ticket_name_matches(yaml_text(doc, cipher), "aes-256-cbc")) {
        return compile_error(result, doc, cipher, "unsupported ticket-cipher; expected aes-256-cbc");
    }
    let hash = member(doc, id, "ticket-hash");
    if hash >= 0 && (!is_string(doc, hash) || (!ticket_name_matches(yaml_text(doc, hash), "sha256")
        && !ticket_name_matches(yaml_text(doc, hash), "sha-256"))) {
        return compile_error(result, doc, hash, "unsupported ticket-hash; expected sha256 or sha-256");
    }
    return read_ticket_store(doc, id, settings, result);
}

fn read_ticket_store(doc: YamlDocument&, id: i64, settings: TicketSettings&, result: ConfigResult&) -> bool {
    let store = member(doc, id, "ticket-store");
    if store >= 0 {
        let value = yaml_text(doc, store);
        if !is_string(doc, store) || (value != "internal" && value != "file") {
            return compile_error(result, doc, store, "unsupported ticket-store; expected internal or file");
        }
        settings.store_file = value == "file";
    }
    let file = member(doc, id, "ticket-file");
    if settings.store_file {
        if file < 0 {
            return compile_error(result, doc, store, "file ticket-store requires ticket-file");
        }
        if !is_string(doc, file) || !resolve_config_path(settings.file_path, config_dir(yaml_source(doc, file)),
            yaml_text(doc, file)) {
            return compile_error(result, doc, file, "invalid ticket-file path");
        }
        settings.file_mark = config_mark(doc, file);
    } else if file >= 0 {
        return compile_error(result, doc, file, "ticket-file requires file ticket-store");
    }
    return true;
}
