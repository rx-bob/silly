namespace standalone;

import quill from "../../vendors/quill";
import silly from "../..";

import os;
import std;

import cgi_env;
import cgi_exec;
import cgi_loop;
import cgi_response;
import cgi_slot;
import cli;

fn::main() {
    let argv = args();
    let cfg = standalone::cgi_cli_parse(argv[1..]);
    if cfg.help {
        standalone::cgi_cli_help();
        exit(0);
    }
    if cfg.error.len > 0 {
        write_stderr(cfg.error);
        write_stderr("\n");
        exit(2);
    }

    let wake_fd = cgi_init_signals();
    var pool = standalone::CgiPool {
    };

    if cfg.listen_path.len > 0 {
        let unlink_rc = cgi_unlink_stale_socket(cfg.listen_path);
        if unlink_rc < 0 {
            write_stderr("silly-cgi: --listen target exists and is not a socket\n");
            exit(2);
        }
        var unix_act = silly_transport::acquire_unix(cfg.listen_path, "", "", 432, false);
        if unix_act.listener.fd < 0 {
            write_stderr("silly-cgi: failed to acquire unix listen socket\n");
            exit(2);
        }
        standalone::cgi_pool_init(pool, cfg.max_workers, true);
        standalone::cgi_log_verbose(cfg.verbose, "silly-cgi: listening on unix socket\n");
        standalone::cgi_run_loop(unix_act.listener.fd, wake_fd as i32, pool, cfg.pass_authz, cfg.verbose);
        silly_transport::retire_unix(unix_act);
    } else {
        let prep_rc = cgi_prepare_inherited_fd(0);
        if prep_rc < 0 {
            write_stderr("silly-cgi: failed to prepare inherited fd 0\n");
            exit(2);
        }
        standalone::cgi_pool_init(pool, cfg.max_workers, false);
        standalone::cgi_log_verbose(cfg.verbose, "silly-cgi: listening on inherited fd 0\n");
        standalone::cgi_run_loop(0, wake_fd as i32, pool, cfg.pass_authz, cfg.verbose);
    }
    exit(0);
}
