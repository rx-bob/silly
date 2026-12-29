extern fn silly_cgi_init_signals() -> i64;

extern fn silly_cgi_signal_state(out_flags: i32[:]) -> i64;

extern fn silly_cgi_prepare_inherited_fd(fd: i32) -> i64;

extern fn silly_cgi_unlink_stale_socket(path: const u8[:]) -> i64;

extern fn silly_cgi_stat_script(path: const u8[:]) -> i64;

extern fn silly_cgi_spawn(
    script_path: const u8[:],
    cwd: const u8[:],
    env_packed: const u8[:],
    fds_out: i32[:],
) -> i64;

extern fn silly_cgi_pipe_read(fd: i32, buf: u8[:]) -> i64;

extern fn silly_cgi_pipe_write(fd: i32, data: const u8[:]) -> i64;

extern fn silly_cgi_signal(pid: i32, force: i32) -> i64;

extern fn silly_cgi_reap(pid: i32, status_out: i32[:]) -> i64;

fn cgi_init_signals() -> i64 {
    return silly_cgi_init_signals();
}

fn cgi_signal_state(out_flags: i32[:]) -> i64 {
    return silly_cgi_signal_state(out_flags);
}

fn cgi_prepare_inherited_fd(fd: i32) -> i64 {
    return silly_cgi_prepare_inherited_fd(fd);
}

fn cgi_unlink_stale_socket(path: const u8[:]) -> i64 {
    return silly_cgi_unlink_stale_socket(path);
}

fn cgi_stat_script(path: const u8[:]) -> i64 {
    return silly_cgi_stat_script(path);
}

fn cgi_spawn(
    script_path: const u8[:],
    cwd: const u8[:],
    env_packed: const u8[:],
    fds_out: i32[:],
) -> i64 {
    return silly_cgi_spawn(script_path, cwd, env_packed, fds_out);
}

fn cgi_pipe_read(fd: i32, buf: u8[:]) -> i64 {
    return silly_cgi_pipe_read(fd, buf);
}

fn cgi_pipe_write(fd: i32, data: const u8[:]) -> i64 {
    return silly_cgi_pipe_write(fd, data);
}

fn cgi_signal(pid: i32, force: i32) -> i64 {
    return silly_cgi_signal(pid, force);
}

fn cgi_reap(pid: i32, status_out: i32[:]) -> i64 {
    return silly_cgi_reap(pid, status_out);
}
