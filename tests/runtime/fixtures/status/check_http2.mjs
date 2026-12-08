import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import http2 from 'node:http2';
import {createInterface} from 'node:readline';
import {setTimeout as delay} from 'node:timers/promises';
import {captureLogs, stopChild} from '../../../http2/interop/support.mjs';

const child = spawn(process.argv[2], [], {stdio: ['ignore', 'pipe', 'pipe']});
const logs = captureLogs(child);
const deadline = AbortSignal.timeout(12000);
const lines = createInterface({input: child.stdout});
let session;

async function response(stream) {
    const [headers] = await once(stream, 'response', {signal: deadline});
    assert.equal(headers[':status'], 200);
    let bytes = 0;
    const chunks = [];
    for await (const chunk of stream) {
        bytes += chunk.length;
        assert(bytes <= 65536);
        chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString();
}

try {
    const exited = once(child, 'exit');
    const [ports] = await once(lines, 'line', {signal: deadline});
    const [, admin] = ports.split(' ').map(Number);
    const origin = 'http://127.0.0.1:' + admin;
    session = http2.connect(origin);
    await once(session, 'remoteSettings', {signal: deadline});
    const first = session.request({':method':'GET', ':path':'/server-status/json?show=main'}, {endStream:false});
    const second = session.request({':method':'GET', ':path':'/server-status'}, {endStream:false});
    const snapshot = response(first);
    const dashboard = response(second);
    // Attach rejection handlers before any deadline or server teardown.
    const complete = Promise.all([snapshot, dashboard]);
    complete.catch(() => {});
    for (;;) {
        const res = await fetch(origin + '/server-status/json?show=main,requests', {signal:deadline});
        assert.equal(res.status, 200);
        const live = await res.json();
        if (live.complete && live.main.h2_at_open_limit === 1 && live.main.h2_open === 2) {
            assert(live.main.owners.some(owner => owner.h2_pool_used === 2 && owner.h2_pool_capacity === 2));
            assert.equal(live.requests.rows.filter(row => row.protocol === 'HTTP/2').length, 2);
            break;
        }
        await delay(50, null, {signal:deadline});
    }
    const announced = once(session, 'goaway', {signal:deadline});
    child.kill('SIGTERM');
    const [code] = await announced;
    assert.equal(code, http2.constants.NGHTTP2_NO_ERROR);
    first.end();
    const draining = JSON.parse(await snapshot);
    assert(draining.main.drain_announcement + draining.main.drain_final + draining.main.drain_half_closed >= 1);
    assert(draining.main.drain_outstanding >= 1);
    second.end();
    assert.match(await dashboard, /Unfinished drains/);
    session.close();
    const [exitCode] = await exited;
    assert.equal(exitCode, 0, logs());
    console.log('HTTP/2 saturation and unfinished GOAWAY drain observed through admitted status responses');
} finally {
    session?.destroy();
    lines.close();
    await stopChild(child);
}
