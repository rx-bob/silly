namespace logger_ownership_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

enum Route {
    Page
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
                path: path
            },
            time: quill::Time.Off,
            ..
        });
    var opts = silly::ServerOptions {
        log_selection: silly::ServerLog.Borrowed {
            logger: borrowed
        },
        ..
    };
    assert(!silly::resolve_server_log(opts));
    assert(opts.resolved_logger.fd == borrowed.fd);
    let result = silly::serve<logger_ownership_test::Route>(silly::ServerOptions {
            log_selection: silly::ServerLog.Borrowed {
                logger: borrowed
            },
            port: -1,
            ..
        }, logger_ownership_test::routes, logger_ownership_test::handle);
    assert(!result.ok);
    assert(result.error == silly::ServerError.InvalidOptions);
    let runtime_result = silly::serve_runtime("127.0.0.1", -1, silly::RuntimeOptions {
            worker: silly::WorkerOptions {
                log_selection: silly::ServerLog.Borrowed {
                    logger: borrowed
                },
                ..
            },
            ..
        }, 0, logger_ownership_test::noop_worker);
    assert(!runtime_result.ok);
    assert(runtime_result.error == silly::ServerError.InvalidOptions);
    quill::info(borrowed, "borrowed logger remains open");
    quill::close(borrowed);
    var records: u8[>..] = [];
    assert(read_file(path, records));
    assert(find(records, "cause=invalid_options") >= 0);
    assert(find(records, "borrowed logger remains open") >= 0);
    delete_file(path);
    logger_ownership_test::check_async();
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
