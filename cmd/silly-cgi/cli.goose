namespace standalone;

import os;
import std;

const CGI_DEFAULT_MAX_WORKERS: i64 = 64;
const CGI_MAX_WORKERS_LIMIT: i64 = 64;
const CGI_MAX_UNIX_PATH: i64 = 103;

struct CgiCliConfig {
    listen_path: const u8[:] = "",
    max_workers: i64 = CGI_DEFAULT_MAX_WORKERS,
    pass_authz: bool = false,
    verbose: bool = false,
    help: bool = false,
    error: const u8[:] = "",
}

fn cgi_has_nul(bytes: const u8[:]) -> bool {
    for b in bytes {
        if b == 0 {
            return true;
        }
    }
    return false;
}

fn cgi_parse_u64(text: const u8[:], out: i64&) -> bool {
    if text.len == 0 {
        return false;
    }
    var acc: i64 = 0;
    for b in text {
        if b < 48 || b > 57 {
            return false;
        }
        let digit = (b - 48) as i64;
        if acc > 1000000 {
            return false;
        }
        acc = acc * 10 + digit;
    }
    out = acc;
    return true;
}

fn cgi_cli_read_operand<A>(
    arguments: A,
    index: i64&,
    arg: const u8[:],
    split: i64,
    allow_eq: bool
) -> const u8[:] {
    if split >= 0 {
        if !allow_eq {
            return arg[..0];
        }
        return arg[split + 1..];
    }
    if index < arguments.len && !starts_with(arguments[index], "-") {
        let val = arguments[index];
        index += 1;
        return val;
    }
    return arg[..0];
}

fn cgi_cli_parse<A>(arguments: A) -> CgiCliConfig {
    var cfg = CgiCliConfig {
    };
    var index: i64 = 0;
    while index < arguments.len {
        let arg = arguments[index];
        index += 1;
        if arg == "-h" || arg == "--help" {
            cfg.help = true;
        } else if arg == "--pass-authz" {
            cfg.pass_authz = true;
        } else if arg == "--verbose" || arg == "-v" {
            cfg.verbose = true;
        } else {
            let split = find(arg, "=");
            let opt = if split >= 0 {
                arg[..split]
            } else {
                arg
            };
            let is_listen = opt == "--listen" || opt == "-l";
            let is_workers = opt == "--max-workers" || opt == "--max-children";
            if !is_listen && !is_workers {
                cfg.error = "unknown option or positional argument";
                break;
            }
            let allow_eq = opt == "--listen" || opt == "--max-workers" || opt == "--max-children";
            let operand = cgi_cli_read_operand(arguments, index, arg, split, allow_eq);
            if operand.len == 0 {
                cfg.error = "missing option argument";
                break;
            }
            if is_listen {
                if operand.len > CGI_MAX_UNIX_PATH || cgi_has_nul(operand) {
                    cfg.error = "invalid --listen unix socket path";
                    break;
                }
                cfg.listen_path = operand;
            } else {
                var parsed: i64 = 0;
                if !cgi_parse_u64(operand, parsed) || parsed < 1 || parsed > CGI_MAX_WORKERS_LIMIT {
                    cfg.error = "invalid --max-workers value (must be 1..64)";
                    break;
                }
                cfg.max_workers = parsed;
            }
        }
    }
    return cfg;
}

fn cgi_cli_help() {
    write_stdout("silly-cgi: FastCGI-to-CGI gateway\n");
    write_stdout("Usage: silly-cgi [OPTIONS]\n");
    write_stdout("  -l, --listen PATH          Unix socket path (default: inherited fd 0)\n");
    write_stdout("  --max-workers N            Max concurrent CGI children (1..64, default 64)\n");
    write_stdout("  --max-children N           Alias for --max-workers\n");
    write_stdout("  --pass-authz               Forward HTTP_AUTHORIZATION to CGI environment\n");
    write_stdout("  -v, --verbose              Log diagnostics to stderr\n");
    write_stdout("  -h, --help                 Show this help and exit\n");
}
