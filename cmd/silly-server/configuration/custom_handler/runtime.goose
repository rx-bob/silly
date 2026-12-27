namespace standalone;

import silly from "../../../..";

import config;
import configuration.types;
import prepare;
import site;

fn bind_site_app_maps(prepared: PreparedSite&) {
    prepared.app.mime_maps = prepared.mime_maps[..];
    prepared.app.mime_entries = prepared.mime_entries[..];
    prepared.app.ext_maps = prepared.ext_maps[..];
    prepared.app.ext_entries = prepared.ext_entries[..];
    prepared.app.ext_env_rules = prepared.ext_env_rules[..];
    prepared.app.ext_env_bytes = prepared.ext_env_bytes[..];
    prepared.app.mount_ext_map_ids = prepared.mount_ext_map_ids[..];
}

fn site_compiled_extension_map(app: SiteApp&, ext_map_id: i64) -> silly::CompiledExtensionMap {
    if ext_map_id < 0 || ext_map_id >= app.ext_maps.len {
        return silly::EMPTY_COMPILED_EXTENSION_MAP;
    }
    let span = app.ext_maps[ext_map_id];
    return silly::CompiledExtensionMap {
        entries: app.ext_entries[span.entry_start..span.entry_start + span.entry_count],
        env_rules: app.ext_env_rules[span.env_rule_start..span.env_rule_start + span.env_rule_count],
        env_bytes: app.ext_env_bytes[span.env_byte_start..span.env_byte_start + span.env_byte_count],
        has_dynamic: span.has_dynamic,
        default_index: span.default_index,
    };
}

fn find_site_mount_ext_map_id(app: SiteApp&, mount: silly::FileMount&) -> i64 {
    if app.ext_maps.len == 0 {
        return -1;
    }
    for i in app.mounts.len {
        if i < app.mount_ext_map_ids.len
            && app.mounts[i].root.fd == mount.root.fd
            && app.mounts[i].mime_map_id == mount.mime_map_id {
                return app.mount_ext_map_ids[i];
        }
    }
    return -1;
}

fn apply_site_extension_media(
    app: SiteApp&,
    extensions: const silly::StaticExtension[:],
    state: silly::StaticTransfer&,
) {
    let ext_map_id = find_site_mount_ext_map_id(app, state.mount);
    if ext_map_id >= 0 && ext_map_id < app.ext_maps.len {
        let ext_map = site_compiled_extension_map(app, ext_map_id);
        let res = silly::extension_lookup_path(ext_map, state.path);
        if res.found && res.kind == silly::ExtensionHandlerKind.StaticMedia {
            let media = ext_map.entries[res.entry_index].media;
            state.transfer.content_type.append(media);
            let attrs = silly::default_mime_attributes(media);
            state.transfer.mime_compressible = attrs.is_compressible;
            state.transfer.mime_priority = attrs.priority;
            return;
        }
        apply_site_mime_media(app.mime_maps, app.mime_entries, state);
        return;
    }
    apply_site_media(extensions, app.mime_maps, app.mime_entries, state);
}

fn apply_site_extension_log_env<A>(
    ctx: silly::Context<A, silly::StaticTransfer> & ,
    ext_map: const silly::CompiledExtensionMap&,
    resolved_path: const u8[:],
) {
    if ext_map.entries.len == 0 {
        return;
    }
    let res = silly::extension_lookup_path(ext_map, resolved_path);
    if !res.found {
        return;
    }
    for i in res.env_count {
        let rule = ext_map.env_rules[res.env_start + i];
        let name = ext_map.env_bytes[rule.name_off..rule.name_off + rule.name_len];
        if rule.unset {
            silly::unset_log_env(ctx, name);
        } else {
            let val = ext_map.env_bytes[rule.val_off..rule.val_off + rule.val_len];
            silly::set_log_env(ctx, name, val);
        }
    }
}

struct SiteDynamicStub {
}

fn call<A>(
    stub: SiteDynamicStub&,
    ctx: silly::Context<A, silly::StaticTransfer> & ,
    script: silly::ScriptResolution,
) {
    silly::decline(ctx);
}

fn prepare_failure(message: const u8[:], system_error: i32 = 0, offset: i64 = -1) -> PrepareResult {
    return PrepareResult {
        error: message,
        system_error: system_error,
        offset: offset,
        ..
    };
}

fn prepare_failure_at(config: Config&, mark: ConfigMark, message: const u8[:], system_error: i32 = 0) -> PrepareResult {
    var failure = prepare_failure(message, system_error, mark.offset);
    if mark.source >= 0 {
        let source = config.sources[mark.source];
        failure.source = source.path;
        failure.line = mark.line;
        failure.column = mark.column;
        failure.parent_source = source.parent_path;
        failure.parent_line = source.parent_line;
    }
    return failure;
}
