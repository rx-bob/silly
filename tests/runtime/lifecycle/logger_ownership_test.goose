namespace logger_ownership_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

enum Route {
    Page,
}
type Context = silly::Context<silly::NoState, silly::NoStream>;
fn routes(router: silly::Router<Route>&) {
    router.get("/", Route.Page);
}

fn handle(ctx: Context&, route: Route) {
}

thread_fn noop_worker(start: silly::WorkerStart, seed: i64) {
}

fn fail_sink(logger: quill::Logger&, config: quill::Config) -> i64 {
    return 0;
}

fn::main() {
    var off = silly::ServerOptions {
        log_config: quill::Config {
            level: quill::OFF,
            ..
        },
        ..
    };
    assert(!silly::resolve_server_log(off));
    assert(off.resolved_logger.cfg.level == quill::OFF);
    assert(off.resolved_logger.sink == 0);
    let path = str("/tmp/silly-log-owner-", clock_ns(), ".log");
    var borrowed = quill::new(quill::Config {
            output: quill::Output.File {
                path: path,
            },
            time: quill::Time.Off,
            ..
        });
    var opts = silly::ServerOptions {
        log_selection: silly::ServerLog.Borrowed {
            logger: borrowed,
        },
        ..
    };
    assert(!silly::resolve_server_log(opts));
    assert(opts.resolved_logger.fd == borrowed.fd);
    let result = silly::serve<logger_ownership_test::Route>(silly::ServerOptions {
            log_selection: silly::ServerLog.Borrowed {
                logger: borrowed,
            },
            port: -1,
            ..
        }, logger_ownership_test::routes, logger_ownership_test::handle);
    assert(!result.ok);
    assert(result.error == silly::ServerError.InvalidOptions);
    assert(result.stage == silly::ServerStage.Startup);
    let runtime_result = silly::serve_runtime("127.0.0.1", -1, silly::RuntimeOptions {
            worker: silly::WorkerOptions {
                log_selection: silly::ServerLog.Borrowed {
                    logger: borrowed,
                },
                ..
            },
            ..
        }, 0, logger_ownership_test::noop_worker);
    assert(!runtime_result.ok);
    assert(runtime_result.error == silly::ServerError.InvalidOptions);
    assert(runtime_result.stage == silly::ServerStage.Startup);
    quill::info(borrowed, "borrowed logger remains open");
    quill::close(borrowed);
    var records: u8[>..] = [];
    assert(read_file(path, records));
    let invalid_first = find(records, "cause=invalid_options");
    assert(invalid_first >= 0);
    let invalid_second = find(records[invalid_first + 1..], "cause=invalid_options");
    assert(invalid_second >= 0);
    assert(find(records[invalid_first + 1 + invalid_second + 1..], "cause=invalid_options") < 0);
    assert(find(records, "phase=startup") >= 0);
    assert(find(records, "borrowed logger remains open") >= 0);
    delete_file(path);
    logger_ownership_test::check_async();
    logger_ownership_test::check_error_log();
}

fn check_async() {
    var failed = silly::ServerOptions {
        ..
    };
    assert(silly::resolve_server_log_with(failed, logger_ownership_test::fail_sink));
    assert(failed.resolved_logger.cfg.level == quill::OFF);
    assert(failed.resolved_logger.sink == 0);
    quill::info(failed.resolved_logger, "must not appear after async failure");
    quill::close(failed.resolved_logger);
    var defaults = silly::ServerOptions {
        ..
    };
    assert(silly::resolve_server_log(defaults));
    assert(defaults.resolved_logger.cfg.level == quill::INFO);
    assert(defaults.resolved_logger.cfg.async);
    assert(defaults.resolved_logger.sink != 0);
    assert(!silly::resolve_server_log(defaults));
    quill::close(defaults.resolved_logger);
}

fn check_error_log() {
    var occupied = silly_transport::listen("127.0.0.1", 0, 4);
    assert(occupied.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(occupied.descriptor).count as i32;
    assert(port > 0);
    let regular_path = str("/tmp/silly-regular-", clock_ns(), ".log");
    let error_path = str("/tmp/silly-errors-", clock_ns(), ".log");
    var regular = quill::new(quill::Config {
            output: quill::Output.File {
                path: regular_path,
            },
            time: quill::Time.Off,
            ..
        });
    var errors = quill::new(quill::Config {
            output: quill::Output.File {
                path: error_path,
            },
            time: quill::Time.Off,
            ..
        });
    var options = silly::ServerOptions {
        port: port,
        log_selection: silly::ServerLog.Borrowed {
            logger: regular,
        },
        error_log: silly::ErrorLog.Borrowed {
            logger: errors,
        },
        ..
    };
    let system_error = check_basic_error_destinations(options, regular, errors, regular_path, error_path);
    check_alias_destination(regular, regular_path, port);
    check_runtime_bind(regular, errors, error_path, port, system_error);
    quill::close(errors);
    quill::close(regular);
    delete_file(regular_path);
    delete_file(error_path);
    silly_transport::close(occupied.descriptor);
}

fn check_basic_error_destinations(options: silly::ServerOptions, regular: quill::Logger,
    errors: quill::Logger, regular_path: const u8[:], error_path: const u8[:]) -> i32 {
    let result = silly::serve<Route>(options, routes, handle);
    assert(!result.ok);
    assert(result.error == silly::ServerError.Listen);
    assert(result.stage == silly::ServerStage.Startup);
    assert(result.system_error != 0);
    quill::info(errors, "caller error logger remains live");
    var records: u8[>..] = [];
    assert(read_file(error_path, records));
    assert(find(records, "phase=startup") >= 0);
    assert(find(records, "reason=listen") >= 0);
    assert(find(records, "cause=listen") >= 0);
    assert(find(records, str("system_error=", result.system_error)) >= 0);
    let first = find(records, "server failure");
    assert(first >= 0);
    assert(find(records[first + 1..], "server failure") < 0);
    assert(find(records, "caller error logger remains live") >= 0);
    records.clear();
    quill::info(regular, "regular remains live");
    assert(read_file(regular_path, records));
    assert(find(records, "server failure") < 0);
    options.error_log = silly::ErrorLog.Inherit;
    let inherited = silly::serve<Route>(options, routes, handle);
    assert(inherited.error == silly::ServerError.Listen);
    let off_path = str("/tmp/silly-off-errors-", clock_ns(), ".log");
    var off = quill::new(quill::Config {
            level: quill::OFF,
            output: quill::Output.File {
                path: off_path,
            },
            ..
        });
    options.error_log = silly::ErrorLog.Borrowed {
        logger: off,
    };
    let silenced = silly::serve<Route>(options, routes, handle);
    assert(silenced.error == silly::ServerError.Listen);
    assert(silenced.system_error == result.system_error);
    quill::close(off);
    records.clear();
    assert(read_file(regular_path, records));
    let inherited_first = find(records, "server failure");
    assert(inherited_first >= 0);
    assert(find(records[inherited_first + 1..], "server failure") < 0);
    assert(find(records, "reason=listen") >= 0);
    records.clear();
    if read_file(off_path, records) {
        assert(find(records, "server failure") < 0);
        delete_file(off_path);
    }
    return result.system_error;
}

fn check_alias_destination(regular: quill::Logger, regular_path: const u8[:], port: i32) {
    var records: u8[>..] = [];
    let options = silly::ServerOptions {
        port: port,
        log_selection: silly::ServerLog.Borrowed {
            logger: regular,
        },
        error_log: silly::ErrorLog.Borrowed {
            logger: regular,
        },
        ..
    };
    let aliased = silly::serve<Route>(options, routes, handle);
    assert(aliased.error == silly::ServerError.Listen);
    records.clear();
    assert(read_file(regular_path, records));
    let alias_first = find(records, "server failure");
    assert(alias_first >= 0);
    let alias_second = find(records[alias_first + 1..], "server failure");
    assert(alias_second >= 0);
    assert(find(records[alias_first + 1 + alias_second + 1..], "server failure") < 0);
}

fn check_runtime_bind(regular: quill::Logger, errors: quill::Logger, error_path: const u8[:],
    port: i32, system_error: i32) {
    var records: u8[>..] = [];
    let runtime_bind = silly::serve_runtime("127.0.0.1", port, silly::RuntimeOptions {
            worker: silly::WorkerOptions {
                log_selection: silly::ServerLog.Borrowed {
                    logger: regular
                },
                error_log: silly::ErrorLog.Borrowed {
                    logger: errors
                },
                ..
            },
            ..
        }, 0, logger_ownership_test::noop_worker);
    assert(runtime_bind.error == silly::ServerError.Listen);
    assert(runtime_bind.stage == silly::ServerStage.Startup);
    assert(runtime_bind.system_error == system_error);
    records.clear();
    assert(read_file(error_path, records));
    let runtime_first = find(records, "server failure");
    assert(runtime_first >= 0);
    let runtime_second = find(records[runtime_first + 1..], "server failure");
    assert(runtime_second >= 0);
    assert(find(records[runtime_first + 1 + runtime_second + 1..], "server failure") < 0);
}
