#!/usr/bin/env python3
"""Compare a native -O2 fixture's INFO/OFF HTTP logging and stalled-sink progress.

Fixture contract: BINARY --port PORT --workers N --logging info|off. It serves
GET / with a small Content-Length response, emits default logfmt access messages named
"http access" on stderr, and drains its logger on SIGTERM. Run e.g.:
  goose build tests/performance/quill_access_server.goose --offline -O2 -o /tmp/quill-access
  python3 tests/performance/quill_access.py /tmp/quill-access --build-command 'goose build tests/performance/quill_access_server.goose --offline -O2 -o /tmp/quill-access'
The binary must be built once, with runtime logging selection. Results are JSON;
a failing or inconclusive gate exits nonzero. Run on an otherwise idle machine.
"""
import argparse
import concurrent.futures
import http.client
import hashlib
import json
import math
import os
import platform
import re
import signal
import socket
import statistics
import subprocess
import sys
import threading
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '../..'))


def command_output(command):
    try:
        return subprocess.check_output(command, cwd=ROOT, stderr=subprocess.STDOUT,
                                       text=True, timeout=10).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return f'unavailable: {exc}'


def access_line(line):
    return re.search(rb'(?:^|\s)msg="http access"(?:\s|$)', line) is not None


class Capture:
    def __init__(self, pipe):
        self.pipe = pipe
        self.spool = tempfile.TemporaryFile()
        self.reader = None
        self.routes = 0
        self.access = self.drops = self.dropped_records = self.lines = 0

    def start(self):
        self.reader = subprocess.Popen(['cat'], stdin=self.pipe, stdout=self.spool)
        self.pipe.close()

    def warmup_records(self, expected, timeout):
        offset = 0
        count = 0
        pending = b''
        deadline = time.monotonic() + timeout
        while count < expected:
            chunk = os.pread(self.spool.fileno(), 65536, offset)
            if chunk:
                offset += len(chunk)
                lines = (pending + chunk).split(b'\n')
                pending = lines.pop()
                count += sum(access_line(line) for line in lines)
            elif time.monotonic() >= deadline:
                raise RuntimeError(f'warm-up drain recorded {count} of {expected} completions')
            else:
                time.sleep(.005)
        return count

    def finish(self, timeout):
        self.reader.wait(timeout=timeout)
        if self.reader.returncode:
            raise RuntimeError('stderr drain failed')
        self.spool.seek(0)
        for raw in self.spool:
            self.lines += 1
            if b'msg="http route"' in raw:
                self.routes += 1
            if access_line(raw):
                self.access += 1
            if b'msg="quill dropped records"' in raw:
                self.drops += 1
                match = re.search(rb'(?:^|\s)dropped=(\d+)(?:\s|$)', raw)
                if match:
                    self.dropped_records += int(match.group(1))
        self.spool.close()


def reserve_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def start(binary, workers, mode, timeout, drain):
    port = reserve_port()
    cmd = [binary, '--port', str(port), '--workers', str(workers), '--logging', mode]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    capture = Capture(proc.stderr)
    if drain:
        capture.start()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f'fixture exited during startup: {cmd}, status {proc.returncode}')
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=.1):
                return proc, capture, port, cmd
        except OSError:
            time.sleep(.02)
    proc.kill()
    proc.wait()
    raise RuntimeError(f'fixture failed to listen: {cmd}')


def stop(proc, capture, timeout, already_draining=True):
    if not already_draining:
        capture.start()
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise RuntimeError('fixture did not shut down and drain before deadline')
    capture.finish(timeout)
    if proc.returncode != 0:
        raise RuntimeError(f'fixture exited with status {proc.returncode}')


def workload(port, count, concurrency, timeout):
    started = []
    barrier = threading.Barrier(concurrency, action=lambda: started.append(time.perf_counter()))
    deadline = time.monotonic() + timeout
    def client(index):
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
        latencies = []
        try:
            conn.connect()
            barrier.wait(timeout=timeout)
            for _ in range(count // concurrency + (index < count % concurrency)):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('HTTP workload exceeded deadline')
                conn.sock.settimeout(remaining)
                before = time.perf_counter()
                conn.request('GET', '/')
                response = conn.getresponse()
                body = response.read()
                if response.status != 200 or not body:
                    raise RuntimeError(f'unexpected response: {response.status}, {len(body)} bytes')
                latencies.append(time.perf_counter() - before)
            return latencies, time.perf_counter()
        finally:
            conn.close()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        samples = list(pool.map(client, range(concurrency)))
    elapsed = max(finished for _, finished in samples) - started[0]
    latencies = [latency for part, _ in samples for latency in part]
    return {'completed': len(latencies), 'seconds': elapsed,
            'rps': len(latencies) / elapsed,
            'p99_ms': sorted(latencies)[math.ceil(.99 * len(latencies)) - 1] * 1000}


def healthy(args, workers, mode):
    proc, capture, port, cmd = start(args.binary, workers, mode, args.timeout, True)
    try:
        warm = workload(port, args.warmup, args.concurrency, args.timeout)
        warm_records = capture.warmup_records(warm['completed'] if mode == 'info' else 0, args.timeout)
        result = workload(port, args.requests, args.concurrency, args.timeout)
    finally:
        stop(proc, capture, args.timeout)
    expected = warm['completed'] + result['completed'] if mode == 'info' else 0
    result.update(mode=mode, workers=workers, command=cmd, warmup=warm['completed'],
                  access_records=capture.access, expected_access_records=expected,
                  warmup_access_records=warm_records, measured_access_records=capture.access - warm_records,
                  route_mappings=capture.routes,
                  drop_notices=capture.drops, stderr_lines=capture.lines)
    result['records_ok'] = (capture.access == expected and capture.drops == 0
                            and capture.routes == (1 if mode == 'info' else 0))
    return result


def stalled(args, workers):
    proc, capture, port, cmd = start(args.binary, workers, 'info', args.timeout, False)
    result = None
    try:
        result = workload(port, args.stall_requests, args.concurrency, args.timeout)
        progress = workload(port, args.concurrency * 2, args.concurrency, args.timeout)
    finally:
        stop(proc, capture, args.timeout, already_draining=False)
    result.update(command=cmd, workers=workers, accepted_records=capture.access,
                  drop_notices=capture.drops, dropped_records=capture.dropped_records,
                  progress_completed=progress['completed'], stderr_lines=capture.lines)
    # A drop notice demonstrates bounded queue saturation, not merely a full pipe.
    result['passed'] = (result['completed'] == args.stall_requests and capture.drops > 0
                        and progress['completed'] == args.concurrency * 2 and capture.access > 0
                        and capture.dropped_records > progress['completed']
                        and capture.routes == 1 and capture.access + capture.dropped_records == result['completed'] + progress['completed'])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary', help='path to the single optimized fixture binary')
    parser.add_argument('--build-command', required=True, help='exact command used to build the fixture with -O2')
    parser.add_argument('--compiler-command', default='goose --version')
    parser.add_argument('--requests', type=int, default=10000)
    parser.add_argument('--warmup', type=int, default=1000)
    parser.add_argument('--concurrency', type=int, default=8)
    parser.add_argument('--workers', type=int, default=4, help='multiworker count')
    parser.add_argument('--repetitions', type=int, default=3)
    parser.add_argument('--stall-requests', type=int, default=300000)
    parser.add_argument('--timeout', type=float, default=30)
    args = parser.parse_args()
    if min(args.requests, args.warmup, args.concurrency, args.repetitions, args.stall_requests) < 1 or args.workers < 2 or args.timeout <= 0:
        parser.error('counts and timeout must be positive; multiworker count must be at least 2')
    args.binary = os.path.abspath(args.binary)
    import shlex
    report = {'platform': platform.platform(), 'python': sys.version, 'cpu': platform.processor(),
              'revision': command_output(['git', 'rev-parse', 'HEAD']),
              'working_tree_dirty': bool(command_output(['git', 'status', '--porcelain'])),
              'quill_revision': command_output(['git', '-C', 'vendors/quill', 'rev-parse', 'HEAD']),
              'binary_sha256': hashlib.sha256(open(args.binary, 'rb').read()).hexdigest(),
              'compiler': command_output(shlex.split(args.compiler_command)),
              'build_command': args.build_command, 'binary': args.binary,
              'parameters': vars(args).copy(), 'healthy': [], 'stalled': []}
    try:
        for workers in (1, args.workers):
            runs = []
            for repetition in range(args.repetitions):
                for mode in (('off', 'info') if repetition % 2 == 0 else ('info', 'off')):
                    runs.append(healthy(args, workers, mode))
            off = [r for r in runs if r['mode'] == 'off']
            info = [r for r in runs if r['mode'] == 'info']
            def spread(items, key):
                values = [item[key] for item in items]
                return {'min': min(values), 'median': statistics.median(values), 'max': max(values)}
            off_rps, info_rps = spread(off, 'rps'), spread(info, 'rps')
            off_p99, info_p99 = spread(off, 'p99_ms'), spread(info, 'p99_ms')
            ratios = {'throughput': info_rps['median'] / off_rps['median'],
                      'p99': info_p99['median'] / off_p99['median']}
            passed = (ratios['throughput'] >= .95 and ratios['p99'] <= 1.05
                      and all(r['records_ok'] for r in runs))
            report['healthy'].append({'workers': workers, 'runs': runs, 'off_rps': off_rps,
                'info_rps': info_rps, 'off_p99_ms': off_p99, 'info_p99_ms': info_p99,
                'ratios': ratios, 'result': 'pass' if passed else 'miss'})
            report['stalled'].append(stalled(args, workers))
        report['result'] = 'pass' if all(x['result'] == 'pass' for x in report['healthy']) and all(x['passed'] for x in report['stalled']) else 'miss'
    except (OSError, RuntimeError, TimeoutError, http.client.HTTPException, threading.BrokenBarrierError) as exc:
        report['result'] = 'inconclusive'
        report['error'] = str(exc)
    print(json.dumps(report, indent=2))
    return 0 if report['result'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
