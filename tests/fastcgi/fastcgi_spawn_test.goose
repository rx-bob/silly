import cli from "../../cmd/silly-server";
import client from "../../packages/client";
import quic from "../../packages/quic";
import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import os;
import std;

import cli.configuration.fastcgi.spawn_manager;

fn test_user_validation() {
    var specs: standalone::FastCgiSpawnSpec[1] = [standalone::FastCgiSpawnSpec {
        command: "sleep 1",
        user: "",
        ..
    }];
    var resolved: standalone::FastCgiSpawnSpec[1] = [standalone::FastCgiSpawnSpec {
        ..
    }];
    var err = standalone::FastCgiErrorBuf {
        ..
    };

    let root_worker = standalone::ServiceIdentity {
        uid: 65534,
        gid: 65534,
        drop: true,
    };
    assert(standalone::fastcgi_validate_spawn_users(specs[..], 0, 0, root_worker, resolved[..], err));
    assert(resolved[0].uid == 65534);
    assert(resolved[0].gid == 65534);
    assert(resolved[0].drop_user);

    let nonroot_worker = standalone::ServiceIdentity {
        uid: 501,
        gid: 20,
        drop: false,
    };
    assert(standalone::fastcgi_validate_spawn_users(specs[..], 501, 20, nonroot_worker, resolved[..], err));
    assert(resolved[0].uid == 501);
    assert(resolved[0].gid == 20);
    assert(!resolved[0].drop_user);

    specs[0].user = "root";
    assert(!standalone::fastcgi_validate_spawn_users(specs[..], 0, 0, root_worker, resolved[..], err));
    assert(err.len > 0);

    specs[0].user = "silly_nonexistent_user_xyz_12345";
    err.len = 0;
    assert(!standalone::fastcgi_validate_spawn_users(specs[..], 501, 20, nonroot_worker, resolved[..], err));
    assert(err.len > 0);

    specs[0].user = "nobody";
    err.len = 0;
    assert(!standalone::fastcgi_validate_spawn_users(specs[..], 501, 20, nonroot_worker, resolved[..], err));
    assert(err.len > 0);

    let user_env = "bob";
    if user_env.len > 0 {
        var ids: u64[2] = [0; 2];
        let lookup = silly_transport::decoded(silly_transport::silly_unix_user(user_env, ids));
        if lookup.status == silly_transport::IoStatus.Ready && lookup.count == 1 {
            specs[0].user = user_env;
            err.len = 0;
            let ok_worker = standalone::ServiceIdentity {
                uid: ids[0],
                gid: ids[1],
                drop: false,
            };
            assert(standalone::fastcgi_validate_spawn_users(specs[..], ids[0], ids[1], ok_worker, resolved[..], err));
            assert(resolved[0].uid == ids[0]);
            assert(resolved[0].gid == ids[1]);
            assert(!resolved[0].drop_user);
        }
    }
}

fn test_live_spawn_and_graceful_stop() {
    var specs: standalone::FastCgiSpawnSpec[1] = [standalone::FastCgiSpawnSpec {
        command: "sleep 10",
        ..
    }];
    var manager = standalone::FastCgiSpawnManager {
        ..
    };
    let identity = standalone::ServiceIdentity {
        ..
    };
    var err = standalone::FastCgiErrorBuf {
        ..
    };

    assert(standalone::fastcgi_spawn_start_all(manager, specs[..], identity, err));
    assert(manager.count == 1);
    assert(manager.processes[0].sock_len > 0);
    var sock_copy: u8[256] = manager.processes[0].sock_buf;
    let sock_len = manager.processes[0].sock_len;
    var dir_copy: u8[256] = manager.processes[0].dir_buf;
    let dir_len = manager.processes[0].dir_len;

    let conn = silly_transport::connect_unix(sock_copy[..sock_len]);
    assert(conn.status == silly_transport::IoStatus.Ready);
    silly_transport::close(conn.descriptor);

    standalone::fastcgi_spawn_stop_all(manager);
    assert(manager.count == 0);
    standalone::fastcgi_spawn_stop_all(manager);
    assert(manager.count == 0);
    let after = silly_transport::connect_unix(sock_copy[..sock_len]);
    assert(after.status != silly_transport::IoStatus.Ready);
}

fn test_sigkill_escalation() {
    var specs: standalone::FastCgiSpawnSpec[1] = [standalone::FastCgiSpawnSpec {
        command: "trap '' TERM; sleep 10",
        ..
    }];
    var manager = standalone::FastCgiSpawnManager {
        ..
    };
    let identity = standalone::ServiceIdentity {
        ..
    };
    var err = standalone::FastCgiErrorBuf {
        ..
    };

    assert(standalone::fastcgi_spawn_start_all(manager, specs[..], identity, err));
    var sock_copy: u8[256] = manager.processes[0].sock_buf;
    let sock_len = manager.processes[0].sock_len;
    var dir_copy: u8[256] = manager.processes[0].dir_buf;
    let dir_len = manager.processes[0].dir_len;

    standalone::fastcgi_spawn_stop_all(manager);
    assert(manager.count == 0);
    let after = silly_transport::connect_unix(sock_copy[..sock_len]);
    assert(after.status != silly_transport::IoStatus.Ready);
}

fn test_partial_failure_rollback() {
    var specs: standalone::FastCgiSpawnSpec[2] = [standalone::FastCgiSpawnSpec {
        command: "sleep 10",
        ..
    }, standalone::FastCgiSpawnSpec {
        command: "exit 1",
        ..
    }];
    var manager = standalone::FastCgiSpawnManager {
        ..
    };
    let identity = standalone::ServiceIdentity {
        ..
    };
    var err = standalone::FastCgiErrorBuf {
        ..
    };

    assert(!standalone::fastcgi_spawn_start_all(manager, specs[..], identity, err));
    assert(err.len > 0);
    assert(manager.count == 0);
}

fn main() {
    test_user_validation();
    test_live_spawn_and_graceful_stop();
    test_sigkill_escalation();
    test_partial_failure_rollback();
    print("fastcgi_spawn_test: all passed\n");
}
