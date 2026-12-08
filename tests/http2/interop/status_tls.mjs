import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import https from 'node:https';
import http2 from 'node:http2';
import net from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { awaitListener, reservePort, stopChild, captureLogs } from './support.mjs';

const [binary, cert, key, caPath] = process.argv.slice(2);
const ca = readFileSync(caPath);
const STATUS_BYTES_MAX = 65536;
const admin = {'x-test-admin': 'status-fixture'};

function h1(port, agent, path, headers = admin) {
  return new Promise((resolve, reject) => {
    const req = https.get({ hostname: '127.0.0.1', servername: 'localhost', port, path, ca,
      agent, headers }, res => {
      const parts = [];
      let bytes = 0;
      res.on('data', b => {
        bytes += b.length;
        if (bytes > STATUS_BYTES_MAX) {
          req.destroy(new Error('status body limit exceeded'));
          return;
        }
        parts.push(b);
      });
      res.on('end', () => resolve({status: res.statusCode, body: Buffer.concat(parts).toString()}));
      res.on('error', reject);
    });
    req.setTimeout(3000, () => req.destroy(new Error('H1 timeout')));
    req.on('error', reject);
  });
}
function h2(session, path) {
  return new Promise((resolve, reject) => {
    const req = session.request({':path': path, ...admin});
    const parts = [];
    let status;
    req.on('response', headers => { status = headers[':status']; });
    let bytes = 0;
    req.on('data', b => {
      bytes += b.length;
      if (bytes > STATUS_BYTES_MAX) {
        req.destroy(new Error('status body limit exceeded'));
        return;
      }
      parts.push(b);
    });
    req.on('end', () => resolve({status, body: Buffer.concat(parts).toString()}));
    req.on('error', reject);
    req.setTimeout(3000, () => req.destroy(new Error('H2 timeout')));
    req.end();
  });
}
async function snapshot(port, agent) {
  const response = await h1(port, agent, '/server-status/json?show=ssl,events,durations');
  assert.equal(response.status, 200);
  const json = JSON.parse(response.body);
  assert(json.complete);
  return json;
}

for (const [mode, setting] of [['http2', undefined], ['http2', 'default'], ['http2-runtime', 'timed']]) {
  const port = await reservePort();
  const env = {...process.env};
  delete env.SILLY_STATUS_TEST;
  if (setting) env.SILLY_STATUS_TEST = setting;
  const child = spawn(binary, [mode, String(port), cert, key], {env, stdio: ['ignore','ignore','pipe']});
  const logs = captureLogs(child);
  const agent = new https.Agent({keepAlive: true, maxSockets: 1, ca});
  let session;
  try {
    await awaitListener(port, child);
    if (!setting) {
      assert.equal((await h1(port, agent, '/server-status/json')).status, 404);
      continue;
    }
    assert.equal((await h1(port, agent, '/server-status/json', {})).status, 403);
    session = http2.connect(`https://127.0.0.1:${port}`, {ca, servername: 'localhost'});
    await once(session, 'connect');
    assert.equal((await h2(session, '/healthz')).status, 200);
    assert.equal((await h1(port, agent, '/healthz')).status, 200);
    await new Promise(resolve => {
      const sock = net.connect(port, '127.0.0.1', () => sock.end('not TLS\r\n'));
      sock.on('error', () => {});
      sock.on('close', resolve);
      sock.setTimeout(1000, () => sock.destroy());
    });
    await delay(500);
    const first = await snapshot(port, agent);
    assert(first.ssl.h1_selected >= 1, JSON.stringify(first.ssl));
    assert(first.ssl.h2_selected >= 1, JSON.stringify(first.ssl));
    assert(first.ssl.failed >= 1, JSON.stringify(first.ssl));
    assert(first.events.delivered >= 3, JSON.stringify(first.events));
    const overH2 = await h2(session, '/server-status/json?show=ssl');
    assert.equal(overH2.status, 200);
    assert(JSON.parse(overH2.body).ssl.h2_selected >= 1);
    if (setting === 'default') {
      assert.equal(first.durations.enabled, false);
      assert.equal(first.durations.total.count, 0);
    } else {
      assert.equal(first.durations.enabled, true);
      assert(first.durations.total.count >= 3, JSON.stringify(first.durations));
      for (let i = 0; i < 3; i++) assert.equal((await h1(port, agent, '/healthz')).status, 200);
      await delay(500);
      const later = await snapshot(port, agent);
      assert(later.durations.total.count > first.durations.total.count);
      assert.equal(later.durations.connection_setup.count, first.durations.connection_setup.count);
    }
  } catch (error) {
    console.error(mode, setting, logs());
    throw error;
  } finally {
    session?.destroy();
    agent.destroy();
    await stopChild(child);
  }
}
console.log('status TLS selection, failure, persistence and lifetime timing passed');

async function streamingPressure() {
  const port = await reservePort();
  const env = {...process.env, SILLY_STATUS_TEST: 'timed', SILLY_H2_TEST_LIMITS: '5'};
  const child = spawn(binary, ['http2-stream', String(port), cert, key], {
    env, stdio: ['ignore', 'ignore', 'pipe']
  });
  const logs = captureLogs(child);
  const agent = new https.Agent({keepAlive: true, maxSockets: 1, ca});
  let session;
  try {
    await awaitListener(port, child);
    session = http2.connect(`https://127.0.0.1:${port}`, {ca, servername: 'localhost',
      settings: { initialWindowSize: 16384 }});
    await once(session, 'remoteSettings');
    const echo = session.request({':path': '/echo', ':method': 'POST'});
    echo.on('error', () => {});
    echo.pause();
    echo.end(Buffer.alloc(131072, 'x'));
    const [headers] = await once(echo, 'response');
    assert.equal(headers[':status'], 200);
    const queued = session.request({':path': '/healthz'});
    queued.on('error', () => {});
    queued.end();
    async function main() {
      const got = await h1(port, agent, '/server-status/json?show=main,events');
      assert.equal(got.status, 200);
      return JSON.parse(got.body);
    }
    let held;
    const wait = Date.now() + 5000;
    while (Date.now() < wait) {
      held = await main();
      if (held.main.h2_pending >= 1 && held.main.h2_streaming >= 1) break;
      await delay(100);
    }
    assert(held.main.h2_pending >= 1 && held.main.h2_streaming >= 1, JSON.stringify(held));
    assert(held.main.h2_at_running_limit >= 1 && held.main.h2_at_streaming_limit >= 1);
    queued.close(http2.constants.NGHTTP2_CANCEL);
    await once(queued, 'close');
    let count = 0;
    echo.on('data', chunk => { count += chunk.length; });
    const ended = once(echo, 'end');
    echo.resume();
    await ended;
    assert.equal(count, 131072);
    await delay(500);
    const released = await main();
    assert.equal(released.main.h2_pending, 0);
    assert.equal(released.main.h2_running, 0);
    assert.equal(released.main.h2_streaming, 0);
    assert(released.events.peer_cancelled > held.events.peer_cancelled);
  } catch (error) {
    console.error('streaming status pressure', logs());
    throw error;
  } finally {
    session?.destroy();
    agent.destroy();
    await stopChild(child);
  }
}
await streamingPressure();
console.log('status observed streaming backpressure, queued request cancellation and restored DATA credit');
