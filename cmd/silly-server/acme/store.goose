namespace standalone;

import silly from "../../..";
import tls from "../../../packages/tls";

import os;
import std;

import configuration.types;
import tls.acme_clock;

extern fn silly_acme_namespace(url: const u8[:], email: const u8[:], output: u8[:]) -> i64;

extern fn silly_acme_private_directory(path: const u8[:], create: i32) -> i64;

extern fn silly_acme_lock(path: const u8[:]) -> i64;

extern fn silly_acme_open_private(directory: const u8[:]) -> i64;

extern fn silly_acme_copy(source: i32, dest: i32, file: const u8[:], key: i32) -> i64;

extern fn silly_acme_read_version(path: const u8[:]) -> i64;

extern fn silly_acme_write_version(path: const u8[:], version: i64) -> i64;

extern fn silly_acme_sync_directory(path: const u8[:]) -> i64;

fn acme_namespace(config: AcmeConfig&) -> u8[] {
    var name: u8[64] = [0; 64];
    let length = silly_acme_namespace(config.directory_url, config.email, name);
    if length != 64 {
        return str("");
    }
    return str(config.state_dir, "/", name);
}

fn acme_version_path(directory: const u8[:], version: i64) -> u8[] {
    return str(directory, "/set-", version);
}

fn acme_valid_set(directory: const u8[:], hosts: const HostConfig[:], version: i64) -> bool {
    if version <= 0 {
        return false;
    }
    let set = acme_version_path(directory, version);
    if silly_acme_private_directory(set, 0) != 0 {
        return false;
    }
    for host in hosts {
        if host.acme_name.len == 0 {
            continue;
        }
        let prefix = str(set, "/", host.acme_name);
        if silly_acme_private_artifact(set, str(host.acme_name, ".crt")) != 0
            || silly_acme_private_artifact(set, str(host.acme_name, ".key")) != 0
            || !silly_tls::valid_managed_identity(str(prefix, ".crt"), str(prefix, ".key"), host.acme_name) {
            return false;
        }
    }
    return true;
}

extern fn silly_acme_private_artifact(dir: const u8[:], filename: const u8[:]) -> i64;

extern fn silly_acme_new_directory(dir: const u8[:]) -> i64;

extern fn silly_acme_remove_artifact(dir: const u8[:], filename: const u8[:]) -> i64;

extern fn silly_acme_remove_directory(dir: const u8[:]) -> i64;

fn acme_remove_set(directory: const u8[:], hosts: const HostConfig[:], version: i64) {
    if version <= 0 {
        return;
    }
    let set = acme_version_path(directory, version);
    for host in hosts {
        if host.acme_name.len > 0 {
            silly_acme_remove_artifact(set, str(host.acme_name, ".crt"));
            silly_acme_remove_artifact(set, str(host.acme_name, ".key"));
        }
    }
    silly_acme_remove_directory(set);
}

// The manifest stays untouched until all copied files have passed validation.
fn acme_stage_set(directory: const u8[:], hosts: const HostConfig[:], previous: i64) -> i64 {
    let source = str(directory, "/certificates");
    let version = acme_create_set(directory, previous);
    if version <= 0 {
        return -1;
    }
    let set = acme_version_path(directory, version);
    var from_dir = silly_transport::Descriptor {
        fd: silly_acme_open_private(source)as i32
    };
    var to_dir = silly_transport::Descriptor {
        fd: silly_acme_open_private(set)as i32
    };
    defer silly_transport::close(from_dir);
    defer silly_transport::close(to_dir);
    if from_dir.fd < 0 || to_dir.fd < 0 {
        acme_remove_set(directory, hosts, version);
        return -1;
    }
    var ok = true;
    var changed = previous == 0;
    for host in hosts {
        if host.acme_name.len == 0 {
            continue;
        }
        let chain = str(host.acme_name, ".crt");
        let key = str(host.acme_name, ".key");
        if silly_acme_copy(from_dir.fd, to_dir.fd, chain, 0) != 0
            || silly_acme_copy(from_dir.fd, to_dir.fd, key, 1) != 0 {
            ok = false;
            break;
        }
        if previous > 0 {
            let old = str(acme_version_path(directory, previous), "/", chain);
            let next = str(set, "/", chain);
            let order = silly_tls::silly_tls_managed_compare(old, next);
            if order == -2 && silly_acme_private_artifact(acme_version_path(directory, previous), chain) != 0 {
                // A new configured name after restart has no previous leaf.
                changed = true;
                continue;
            }
            if order < 0 {
                ok = false;
                break;
            }
            changed = changed || order > 0;
        }
    }
    if !ok || !acme_valid_set(directory, hosts, version)
        || silly_acme_sync_directory(directory) != 0 {
        acme_remove_set(directory, hosts, version);
        return -1;
    }
    if !changed {
        acme_remove_set(directory, hosts, version);
        return 0;
    }
    return version;
}

extern fn silly_acme_public_directory(dir: const u8[:]) -> i64;

extern fn silly_acme_state_overlaps(state: const u8[:], root: const u8[:]) -> i64;

fn acme_initialize_directory(config: AcmeConfig&, directory: const u8[:]) -> bool {
    if silly_acme_private_directory(config.state_dir, 1) != 0
        || silly_acme_private_directory(directory, 1) != 0
        || silly_acme_private_directory(str(directory, "/certificates"), 1) != 0
        || silly_acme_private_directory(str(directory, "/webroot"), 1) != 0
        || silly_acme_private_directory(str(directory, "/webroot/.well-known"), 1) != 0 {
        return false;
    }
    return silly_acme_public_directory(str(directory, "/webroot/.well-known/acme-challenge")) == 0;
}

fn acme_reap_abandoned(directory: const u8[:], hosts: const HostConfig[:], selected: i64) {
    var listing: u8[>..] = [];
    if !list_dir(directory, listing) {
        return;
    }
    var start = 0;
    for end in listing.len {
        if listing[end] != '\n' {
            continue;
        }
        let name = listing[start..end];
        start = end + 1;
        if !starts_with(name, "set-") || name.len <= 4 {
            continue;
        }
        var version: i64 = 0;
        for byte in name[4..] {
            if byte < '0' || byte > '9' || version > 100000000000000000 {
                version = 0;
                break;
            }
            version = version * 10 + byte - '0';
        }
        if version > 0 && version != selected {
            acme_remove_set(directory, hosts, version);
        }
    }
}

fn acme_selected_expired(directory: const u8[:], hosts: const HostConfig[:], version: i64) -> bool {
    let set = acme_version_path(directory, version);
    for host in hosts {
        if host.acme_name.len == 0 {
            continue;
        }
        var times: i64[2] = [0; 2];
        var digest: u8[32] = [0; 32];
        if silly_tls::acme_clock(str(set, "/", host.acme_name, ".crt"), times, digest) != 1
            || times[1] <= 0 {
            return true;
        }
    }
    return false;
}

fn acme_create_set(directory: const u8[:], previous: i64) -> i64 {
    var version = previous + 1;
    for _ in 32 {
        let result = silly_acme_new_directory(acme_version_path(directory, version));
        if result == 0 {
            return version;
        }
        if result != -2 {
            return -1;
        }
        version += 1;
    }
    return -1;
}
