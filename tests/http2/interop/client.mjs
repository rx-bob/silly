import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { readFileSync } from 'node:fs';
import { aggregateCredit, configuredCredit, configuredExecutorSerial, configuredInputPause, continuationAndRefusal, tlsPressure, legacyUpgrade, gracefulDrain } from './frames.mjs';
import { setTimeout as delay } from 'node:timers/promises';
import { stopChild, captureLogs, reservePort, awaitListener } from './support.mjs';

const [binary, certificate, key, scopeDirectory] = process.argv.slice(2);
const RESPONSE_BYTES_MAX = 8 * 1024 * 1024;

function collect(stream) {
  return new Promise((resolve, reject) => {
    let headers;
    let trailers;
    const chunks = [];
    let bytes = 0;
    stream.on('response', value => { headers = value; });
    stream.on('trailers', value => { trailers = value; });
    stream.on('data', value => {
      bytes += value.length;
      if (bytes > RESPONSE_BYTES_MAX) {
        stream.destroy(new Error('fixture response capture limit exceeded'));
        return;
      }
      chunks.push(value);
    });
    stream.once('error', reject);
    stream.once('end', () => resolve({ headers, trailers, body: Buffer.concat(chunks) }));
  });
}

function get(session) {
  const request = session.request({ ':path': '/healthz' });
  const result = collect(request);
  request.end();
  return result;
}

function upload(session, name) {
  const bytes = Buffer.from(JSON.stringify({ name }));
  const request = session.request({
    ':method': 'POST',
    ':path': '/api/workspaces',
    'content-type': 'application/json',
    'content-length': String(bytes.length),
  }, { endStream: false });
  return { request, bytes };
}

function assertHealth(result) {
  assert.equal(result.headers[':status'], 200);
  assert.equal(result.headers.server, 'silly/source');
  assert.match(result.headers.date, /GMT$/);
  assert(Math.abs(Date.now() - Date.parse(result.headers.date)) < 10000);
  assert.equal(result.body.toString(), 'ok');
}

async function ping(session) {
  const payload = Buffer.from('silly-h2');
  const returned = await new Promise((resolve, reject) => {
    session.ping(payload, (error, duration, received) => error ? reject(error) : resolve(received));
  });
  assert.deepEqual(returned, payload);
}

async function multiplex(url) {
  const session = http2.connect(url, {
    rejectUnauthorized: false,
    settings: { initialWindowSize: 1024 },
  });
  session.setTimeout(5000, () => session.destroy(new Error('HTTP/2 deadline')));
  const settings = once(session, 'remoteSettings');
  await once(session, 'connect');
  try {
    if (url.startsWith('https:')) assert.equal(session.alpnProtocol, 'h2');
    const [peer] = await settings;
    assert.equal(peer.maxConcurrentStreams, 2);

    const first = upload(session, 'upload-a');
    const firstResult = collect(first.request);
    first.request.write(first.bytes.subarray(0, 8));
    const second = await get(session);
    assertHealth(second);
    first.request.end(first.bytes.subarray(8));
    const uploaded = await firstResult;
    assert.equal(uploaded.headers[':status'], 201);
    assert.equal(uploaded.headers.server, 'silly/source');
    assert.match(uploaded.headers.date, /GMT$/);
    assert(Math.abs(Date.now() - Date.parse(uploaded.headers.date)) < 10000);
    assert.equal(JSON.parse(uploaded.body).name, 'upload-a');
    const ordinary = session.request({ ':path': '/headers' });
    const ordinaryResult = collect(ordinary);
    ordinary.end();
    const headerReply = await ordinaryResult;
    assert.deepEqual(headerReply.body, Buffer.from([0, 1, 255, 42]));
    assert.deepEqual(headerReply.headers['set-cookie'], ['a=1', 'b=2']);
    const head = session.request({ ':method': 'HEAD', ':path': '/headers' });
    const headResult = collect(head);
    head.end();
    const headReply = await headResult;
    assert.equal(headReply.headers[':status'], 200);
    assert.equal(headReply.headers['content-length'], '4');
    assert.equal(headReply.body.length, 0);
    assert.deepEqual(headReply.headers['set-cookie'], ['a=1', 'b=2']);

    const withTrailers = session.request({ ':method': 'POST', ':path': '/api/workspaces',
      'content-type': 'application/json' }, { waitForTrailers: true, endStream: false });
    const trailersResult = collect(withTrailers);
    withTrailers.on('wantTrailers', () => withTrailers.sendTrailers({ 'x-check': 'complete' }));
    withTrailers.end('{"name":"trailers"}');
    assert.equal(JSON.parse((await trailersResult).body).name, 'trailers');
    await ping(session);

    const expected = session.request({
      ':method': 'POST', ':path': '/api/workspaces', 'content-type': 'application/json', expect: '100-continue',
    }, { endStream: false });
    const expectedResult = collect(expected);
    const [informational] = await once(expected, 'headers');
    assert.equal(informational[':status'], 100);
    expected.end(Buffer.from('{"name":"continued"}'));
    assert.equal(JSON.parse((await expectedResult).body).name, 'continued');
    const unsupported = session.request({
      ':method': 'POST', ':path': '/api/workspaces', expect: 'unsupported',
    }, { endStream: false });
    const unsupportedResult = collect(unsupported);
    assert.equal((await unsupportedResult).headers[':status'], 417);
    unsupported.end();

    const paused = upload(session, 'x'.repeat(32768));
    paused.request.on('error', () => {});
    const headers = once(paused.request, 'response');
    paused.request.end(paused.bytes);
    assert.equal((await headers)[0][':status'], 201);
    paused.request.pause();
    assertHealth(await get(session));
    await ping(session);
    paused.request.close(http2.constants.NGHTTP2_CANCEL);
    await once(paused.request, 'close');
    assertHealth(await get(session));
    const resumed = upload(session, 'y'.repeat(32768));
    const resumedResult = collect(resumed.request);
    resumed.request.end(resumed.bytes);
    assert.equal(JSON.parse((await resumedResult).body).name.length, 32768);

    console.log(`${session.alpnProtocol ?? 'prior-knowledge'}: streams ${first.request.id},${paused.request.id},${resumed.request.id}; overlap, ping, cancellation and credit passed`);
  } finally {
    session.destroy();
  }
}

async function streaming(url) {
  const session = http2.connect(url, { rejectUnauthorized: false, settings: { initialWindowSize: 1024 } });
  session.setTimeout(5000, () => session.destroy(new Error('stream deadline')));
  await once(session, 'connect');
  try {
    const first = session.request({ ':method': 'POST', ':path': '/echo' }, { endStream: false });
    const firstResult = collect(first);
    const body = Buffer.alloc(4096, 0x5a);
    first.write(body.subarray(0, 2048));
    assertHealth(await get(session));
    first.end(body.subarray(2048));
    const echoed = await firstResult;
    assert.equal(echoed.headers[':status'], 200);
    assert.deepEqual(echoed.body, body);

    const deferred = session.request({ ':path': '/deferred' });
    const deferredResult = collect(deferred);
    deferred.end();
    assertHealth(await get(session));
    const completed = await deferredResult;
    assert.equal(completed.headers[':status'], 200);
    assert.equal(completed.headers['content-length'], '8');
    assert.equal(completed.body.toString(), 'deferred');

    const ordinary = session.request({ ':path': '/stream/alpha' });
    const ordinaryResult = collect(ordinary);
    ordinary.end();
    assert.equal((await ordinaryResult).body.toString(), 'web-stream|id=alpha');

    const cancelled = session.request({ ':method': 'POST', ':path': '/echo' }, { endStream: false });
    cancelled.on('error', () => {});
    cancelled.pause();
    cancelled.write(body);
    await once(cancelled, 'response');
    cancelled.close(http2.constants.NGHTTP2_CANCEL);
    await once(cancelled, 'close');
    assertHealth(await get(session));
    console.log('streamed upload, deferred response, producer cancellation and sibling delivery passed');
  } finally {
    session.destroy();
  }
}

async function persistentHttp1(url, fallbackUpgrade = false) {
  const secure = url.startsWith('https:');
  const transport = secure ? https : http;
  const agent = new transport.Agent({ keepAlive: true, maxSockets: 1, rejectUnauthorized: false,
    ALPNProtocols: ['http/1.1'] });
  async function request(headers = {}) {
    return new Promise((resolve, reject) => {
      const outgoing = transport.get(`${url}/healthz`, { agent, headers }, response => {
        const chunks = [];
        response.on('data', value => chunks.push(value));
        response.on('end', () => resolve({ socket: outgoing.socket, status: response.statusCode,
          body: Buffer.concat(chunks).toString() }));
      });
      outgoing.setTimeout(5000, () => outgoing.destroy(new Error('HTTP/1 deadline')));
      outgoing.on('error', reject);
    });
  }
  try {
    const first = await request();
    const second = await request();
    assert.equal(first.status, 200);
    assert.equal(second.status, 200);
    assert.equal(first.body, 'ok');
    assert.equal(second.body, 'ok');
    assert.equal(first.socket, second.socket);
    const framed = await request({ Connection: 'Upgrade, HTTP2-Settings', Upgrade: 'h2c',
      'HTTP2-Settings': 'AAQAAP__', 'Content-Length': '0' });
    assert.equal(framed.status, 200);
    assert.equal(framed.body, 'ok');
    if (secure || fallbackUpgrade) {
      const upgrade = await request({ Connection: 'Upgrade, HTTP2-Settings', Upgrade: 'h2c',
        'HTTP2-Settings': 'AAQAAP__' });
      assert.equal(upgrade.status, 200);
      assert.equal(upgrade.body, 'ok');
    }
  } finally {
    agent.destroy();
  }
}

async function negotiate(port, protocols, expected) {
  const options = { host: '127.0.0.1', port, servername: 'localhost', rejectUnauthorized: false };
  if (protocols !== undefined) options.ALPNProtocols = protocols;
  const socket = tls.connect(options);
  socket.setTimeout(4000, () => socket.destroy(new Error('TLS deadline')));
  if (expected === 'failure') {
    try {
      await once(socket, 'secureConnect');
      assert.fail('unexpected ALPN overlap');
    } catch (error) {
      assert.notEqual(error.message, 'unexpected ALPN overlap');
    } finally {
      socket.destroy();
    }
    return;
  }
  await once(socket, 'secureConnect');
  assert.equal(socket.alpnProtocol, expected);
  if (expected === false) {
    const chunks = [];
    socket.on('data', data => chunks.push(data));
    socket.write('GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n');
    await once(socket, 'end');
    assert.match(Buffer.concat(chunks).toString(), /^HTTP\/1\.1 200/);
  }
  socket.destroy();
}

function resourceObservations(logs) {
  assert.match(logs, /h2 test storage.*connection_slots=16.*stream_slots=2/);
  const records = [...logs.matchAll(/msg="h2 test lease" connection_slot=(\d+) connection_generation=(\d+) stream_id=(\d+) stream_slot=(\d+) stream_generation=(\d+) active=(\d+) descriptor=(-?\d+) tls_session=(\d+) table=(-?\d+) request=(-?\d+) response=(-?\d+)/g)];
  const first = records.find(match => match[3] === '1');
  const second = records.find(match => match[3] === '3' && match[1] === first?.[1] && match[2] === first?.[2]);
  assert(first && second, 'no overlapping stream observations');
  assert.notEqual(first[4], second[4]);
  assert.equal(second[6], '2');
  assert.equal(first[7], second[7]);
  assert.equal(first[8], second[8]);
  assert.equal(first[9], second[9]);
  assert.notEqual(first[10], second[10]);
  assert.notEqual(first[11], second[11]);
  assert(records.some(match => match[1] === first[1] && match[2] === first[2] &&
    match[4] === first[4] && Number(match[5]) > Number(first[5]) &&
    match[10] === first[10] && match[11] === first[11]));
  const terminals = [...logs.matchAll(/msg="h2 test terminal" connection_slot=(\d+) connection_generation=(\d+) stream_id=(\d+) stream_slot=(\d+) stream_generation=(\d+) handler=(\d+) outcome=(\w+) status=(\d+) payload=(\d+)/g)]
    .filter(match => match[1] === first[1] && match[2] === first[2]);
  for (const id of ['1', '3']) {
    const completed = terminals.filter(match => match[3] === id);
    assert.equal(completed.length, 1, 'each admitted request must have one terminal delivery');
    assert.equal(completed[0][6], '1');
    assert.equal(completed[0][7], 'delivered');
  }
  const reset = terminals.find(match => match[7] === 'cancelled');
  assert(reset, 'expected a single-stream cancellation');
  assert.equal(reset[6], '1');
  assert(Number(reset[9]) <= 1024, 'cancelled response payload exceeded its initial stream credit');
  assert.equal(terminals.filter(match => match[3] === reset[3]).length, 1);
  console.log(`owner slabs: 16 connection / 2 stream; physical identity ${first[1]}:${first[2]}, distinct leases ${first[4]}:${first[5]} and ${second[4]}:${second[5]}, peak 2; descriptor, TLS, HPACK and slab identities stable`);
}

function offerObservations(logs) {
  const offers = [...logs.matchAll(/msg="h2 test offer" stream_id=(\d+) offer=(-?\d+) before=(\d+) after=(\d+) frozen_identity=(-?\d+) frozen_start=(\d+) frozen_length=(\d+) retry=(\d+) blocked=(\d+)/g)];
  const blocked = offers.find(match => match[9] === '1' && match[7] !== '0');
  assert(blocked, 'TLS pressure did not block a committed write');
  assert.equal(blocked[3], blocked[4]);
  assert(offers.some(match => match[8] === '1' && match[9] === '0' && match[2] === blocked[2] &&
    match[3] === blocked[3] && match[5] === blocked[5] && match[6] === blocked[6] &&
    match[7] === blocked[7] && Number(match[4]) > Number(match[3])), 'no matching stable WANT retry');
  console.log('TLS WANT retry retained the same frame, byte cursor and frozen native offer');
}

async function h1OnlyStorage() {
  const port = await reservePort();
  const child = spawn(binary, ['http2-test-h1', String(port)], {
    env: { ...process.env, SILLY_H2_TEST_OBSERVATIONS: '1' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const logs = captureLogs(child);
  try {
    await awaitListener(port, child);
    await persistentHttp1(`http://127.0.0.1:${port}`);
    await delay(100);
    assert.match(logs(), /h2 test storage.*connection_slots=0.*stream_slots=0.*request_bytes=0.*response_bytes=0/);
    console.log('HTTP/1-only owner: zero HTTP/2 slabs');
  } finally {
    await stopChild(child);
  }
}

async function sharedContext() {
  const h2Port = await reservePort();
  const h1Port = await reservePort();
  const child = spawn(binary, ['http2-runtime-shared', String(h2Port), certificate, key, String(h1Port)], {
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  try {
    await awaitListener(h2Port, child);
    await awaitListener(h1Port, child);
    await negotiate(h2Port, ['http/1.1', 'h2'], 'h2');
    await negotiate(h2Port, ['h2', 'http/1.1'], 'h2');
    await negotiate(h1Port, ['h2', 'http/1.1'], 'http/1.1');
    await negotiate(h1Port, ['http/1.1', 'h2'], 'http/1.1');
    await negotiate(h1Port, ['h2'], 'failure');
    await negotiate(h2Port, ['unrelated'], 'failure');
    await negotiate(h2Port, undefined, false);
    await persistentHttp1(`https://127.0.0.1:${h1Port}`);
    console.log('same TLS context: opted-in h2 preferred, H1-only sibling isolated, no ALPN fallback passed');
  } finally {
    await stopChild(child);
  }
}

async function scopedClientAuth() {
  if (!scopeDirectory) return;
  const port = await reservePort();
  const file = name => `${scopeDirectory}/${name}`;
  const child = spawn(binary, ['tls-h2', String(port), file('api.pem'), file('api.key'),
    file('web.pem'), file('web.key'), file('ca.pem')], { stdio: ['ignore', 'ignore', 'inherit'] });
  try {
    await awaitListener(port, child);
    const url = `https://127.0.0.1:${port}`;
    const session = http2.connect(url, { servername: 'web.service.silly.test', rejectUnauthorized: false });
    session.setTimeout(4000, () => session.destroy());
    await once(session, 'connect');
    async function scoped(authority, path) {
      const request = session.request({ ':authority': authority, ':path': path });
      const result = collect(request);
      request.end();
      return result;
    }
    try {
      const denied = scoped('api.service.silly.test', '/api/workspaces');
      const allowed = scoped('web.service.silly.test', '/healthz');
      assert.equal((await denied).headers[':status'], 421);
      assertHealth(await allowed);
      assertHealth(await scoped('web.service.silly.test', '/healthz'));
    } finally { session.destroy(); }
    const authenticated = http2.connect(url, {
      servername: 'api.service.silly.test', rejectUnauthorized: false,
      cert: readFileSync(file('client.pem')), key: readFileSync(file('client.key')),
    });
    authenticated.setTimeout(4000, () => authenticated.destroy());
    await once(authenticated, 'connect');
    try {
      const request = authenticated.request({ ':authority': 'api.service.silly.test', ':path': '/api/workspaces' });
      const result = collect(request);
      request.end();
      const accepted = await result;
      assert.equal(accepted.headers[':status'], 200);
      assert.equal(accepted.body.toString(), 'authenticated-service');
    } finally { authenticated.destroy(); }
    console.log('per-stream authority and client-auth scope isolation passed');
  } finally {
    await stopChild(child);
  }
}

async function responseTrailersH1(url, streamed) {
  const secure = url.startsWith('https:');
  const transport = secure ? https : http;
  const agent = new transport.Agent({ keepAlive: true, maxSockets: 1, rejectUnauthorized: false });
  let socket;
  try {
    for (const [path, te] of [['/trailers', false], ['/trailers', true], ['/empty-trailers', false],
      ...(streamed ? [['/stream-trailers', true]] : [])]) {
      await new Promise((resolve, reject) => {
        const request = transport.get(url + path, { agent,
          headers: te ? { TE: 'trailers', Connection: 'TE, keep-alive' } : {} }, response => {
          if (socket) assert.equal(response.socket, socket);
          else socket = response.socket;
          const chunks = [];
          let bytes = 0;
          response.on('data', chunk => {
            bytes += chunk.length;
            if (bytes > RESPONSE_BYTES_MAX) {
              response.destroy(new Error('response trailer body cap'));
              return;
            }
            chunks.push(chunk);
          });
          response.on('error', reject);
          response.on('end', () => {
            assert.equal(response.statusCode, 200);
            assert.equal(response.headers['transfer-encoding'], 'chunked');
            assert.equal(response.headers['content-length'], undefined);
            assert.equal(response.headers.trailer, 'X-Job-Result');
            assert.equal(Buffer.concat(chunks).toString(), path === '/empty-trailers' ? '' : 'ok');
            assert.equal(response.trailers['x-job-result'], 'ready');
            resolve();
          });
        });
        request.on('error', reject);
      });
    }
  } finally {
    agent.destroy();
  }
}

async function responseTrailers(url, streamed) {
  const session = http2.connect(url, { rejectUnauthorized: false });
  session.setTimeout(5000, () => session.destroy(new Error('response trailer deadline')));
  try {
    for (const path of ['/trailers', '/empty-trailers', ...(streamed ? ['/stream-trailers'] : [])]) {
      const request = session.request({ ':path': path });
      const result = collect(request);
      request.end();
      const reply = await result;
      assert.equal(reply.headers[':status'], 200);
      assert.equal(reply.body.toString(), path === '/empty-trailers' ? '' : 'ok');
      assert.equal(reply.headers.trailer, 'X-Job-Result');
      assert.equal(reply.trailers['x-job-result'], 'ready');
    }
    const reused = await get(session);
    assertHealth(reused);
    assert.equal(reused.trailers, undefined);
  } finally {
    session.destroy();
  }
}

async function identityBudget(url, executor) {
  const session = http2.connect(url, { settings: { maxHeaderListSize: 64 } });
  session.setTimeout(5000, () => session.destroy(new Error('identity budget deadline')));
  try {
    await once(session, 'remoteSettings');
    let request;
    let body;
    if (executor) {
      ({ request, bytes: body } = upload(session, 'bounded identity'));
    } else {
      request = session.request({ ':path': '/healthz' });
    }
    const received = collect(request);
    request.end(body);
    const result = await received;
    assert(result.headers[':status'] >= 400);
    assert.deepEqual(Object.keys(result.headers), [':status']);
    assert.equal(result.body.length, 0);
    console.log(`HTTP/2 ${executor ? 'executor' : 'owner'} bounded minimal final passed`);
  } finally {
    session.destroy();
  }
}

async function identityReset(url) {
  const session = http2.connect(url, { settings: { maxHeaderListSize: 1 } });
  session.setTimeout(5000, () => session.destroy(new Error('identity reset deadline')));
  let finalReceived = false;
  try {
    await once(session, 'remoteSettings');
    const request = session.request({ ':path': '/healthz' });
    request.on('response', () => { finalReceived = true; });
    const received = collect(request);
    request.end();
    await assert.rejects(received);
    assert(!finalReceived);
    console.log('HTTP/2 peer limit below status reset without a final');
  } finally {
    session.destroy();
  }
}

async function identityTraffic(url) {
  async function open() {
    const session = http2.connect(url);
    session.setTimeout(5000, () => session.destroy(new Error('identity deadline')));
    await once(session, 'connect');
    return session;
  }
  async function observe(session) {
    const before = Math.floor(Date.now() / 1000);
    const result = await get(session);
    assertHealth(result);
    const actual = Date.parse(result.headers.date) / 1000;
    const after = Math.floor(Date.now() / 1000);
    assert(actual >= before && actual <= after);
    return actual;
  }
  const observed = [];
  const reused = await open();
  try {
    for (let i = 0; i < 32; i++) observed.push(await observe(reused));
  } finally {
    reused.destroy();
  }
  for (let i = 0; i < 32; i++) {
    const fresh = await open();
    try {
      observed.push(await observe(fresh));
    } finally {
      fresh.destroy();
    }
  }
  assert(observed.length === 64);
  assert(new Set(observed).size < observed.length, 'fixture needs same-second traffic');
  console.log('HTTP/2 real-clock 32 reused + 32 fresh identity responses passed');
}

async function check(mode, secure) {
  const port = await reservePort();
  const child = spawn(binary, [mode, String(port), ...(secure ? [certificate, key] : [])], {
    env: { ...process.env, SILLY_H2_TEST_OBSERVATIONS: '1' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const logs = captureLogs(child, true);
  try {
    await awaitListener(port, child);
    const url = `${secure ? 'https' : 'http'}://127.0.0.1:${port}`;
    if (mode === 'http2-stream') await streaming(url);
    else await multiplex(url);
    await responseTrailers(url, mode === "http2-stream");
    await responseTrailersH1(url, mode === "http2-stream");
    await persistentHttp1(url);
    if (mode === 'http2' && !secure) {
      await continuationAndRefusal(port);
      await aggregateCredit(port);
    }
    if (secure) {
      await negotiate(port, ['http/1.1', 'h2'], 'h2');
      await negotiate(port, ['h2', 'http/1.1'], 'h2');
      await negotiate(port, undefined, false);
    }
    if (mode === 'http2' && secure) {
      await tlsPressure(port);
    }
    await delay(100);
    const captured = logs();
    resourceObservations(captured);
    if (mode === 'http2' && secure) offerObservations(captured);
    console.log(`${mode} ${secure ? 'TLS' : 'plain'}: persistent HTTP/1 passed`);
    if (mode === 'http2' && !secure) {
      await identityTraffic(url);
      await identityReset(url);
    }
    if (!secure && ['http2', 'http2-runtime-executor'].includes(mode)) {
      await identityBudget(url, mode === 'http2-runtime-executor');
    }
  } finally {
    await stopChild(child);
  }
}

for (const mode of ['http2', 'http2-runtime', 'http2-runtime-executor', 'http2-stream']) {
  for (const secure of [false, true]) {
    await check(mode, secure);
  }
}

await sharedContext();
await scopedClientAuth();

await h1OnlyStorage();

async function configuredAdmission() {
  const port = await reservePort();
  const child = spawn(binary, ['http2-stream', String(port)], {
    env: { ...process.env, SILLY_H2_TEST_LIMITS: '1', SILLY_H2_TEST_OBSERVATIONS: '1' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const logs = captureLogs(child);
  try {
    await awaitListener(port, child);
    const session = http2.connect(`http://127.0.0.1:${port}`);
    session.setTimeout(4000, () => session.destroy());
    try {
      const [settings] = await once(session, 'remoteSettings');
      assert.equal(settings.maxConcurrentStreams, 4);
      assert.equal(settings.initialWindowSize, 32768);
      const first = session.request({ ':method': 'POST', ':path': '/echo' }, { endStream: false });
      const firstReply = collect(first);
      first.write('first');
      const second = session.request({ ':method': 'POST', ':path': '/echo' }, { endStream: false });
      const secondReply = collect(second);
      second.write('second');
      assertHealth(await get(session));
      const outputOnly = session.request({ ':path': '/deferred' });
      const outputReply = collect(outputOnly);
      outputOnly.end();
      assert.equal((await outputReply).body.toString(), 'deferred');
      first.end(' upload');
      assert.equal((await firstReply).body.toString(), 'first upload');
      second.end(' upload');
      assert.equal((await secondReply).body.toString(), 'second upload');
      assertHealth(await get(session));
      const held = session.request({ ':method': 'POST', ':path': '/echo' }, { endStream: false });
      const heldReply = collect(held);
      held.write('held');
      const waiting = session.request({ ':method': 'POST', ':path': '/echo' }, { endStream: false });
      waiting.on('error', () => {});
      waiting.write('pending');
      await get(session);
      waiting.close(http2.constants.NGHTTP2_CANCEL);
      await once(waiting, 'close');
      held.end(' request');
      assert.equal((await heldReply).body.toString(), 'held request');
      const large = session.request({ ':method': 'POST', ':path': '/echo' });
      const largeReply = collect(large);
      const largeBody = Buffer.alloc(65536, 'a');
      large.end(largeBody);
      assert.deepEqual((await largeReply).body, largeBody);
      assertHealth(await get(session));
      console.log('Configured limits: advertised credit, independent upload admission, cancellation and window refill passed');
    } finally {
      session.destroy();
    }
    await configuredInputPause(port);
    await delay(100);
    const admissions = [...logs().matchAll(/h2 test admission.*stream_id=(\d+).*running=(\d+).*streaming=(\d+).*pending=(\d+).*input_retained=(\d+).*input_reserved=(\d+).*output_reserved=(\d+)/g)];
    assert(admissions.length > 0);
    assert(admissions.every(match => Number(match[2]) <= 2 && Number(match[3]) <= 1 &&
      Number(match[5]) <= Number(match[6])));
    assert(admissions.some(match => Number(match[5]) > 0 && Number(match[3]) === 1));
    assert.match(logs(), /h2 test storage.*stream_slots=4/);
  } finally {
    await stopChild(child);
  }
}

await configuredAdmission();

async function configuredIdle() {
  const port = await reservePort();
  const child = spawn(binary, ['http2', String(port), certificate, key], {
    env: { ...process.env, SILLY_H2_TEST_LIMITS: '2' },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  try {
    await awaitListener(port, child);
    const url = `https://127.0.0.1:${port}`;
    const session = http2.connect(url, { rejectUnauthorized: false });
    try {
      const closed = once(session, 'close');
      await once(session, 'remoteSettings');
      const start = performance.now();
      let timeout;
      try {
        await Promise.race([closed, new Promise((_, reject) => {
          timeout = setTimeout(() => reject(new Error('selected idle deadline did not close session')), 2000);
        })]);
      } finally { clearTimeout(timeout); }
      assert(performance.now() - start < 1200, 'H2 idle deadline should precede ordinary polling');
    } finally {
      session.destroy();
    }
    await persistentHttp1(url);
    console.log('Selected TLS H2 idle timeout and independent HTTP/1 persistence passed');
  } finally { await stopChild(child); }
}

await configuredIdle();

async function configuredRuntime(mode, secure = false) {
  const port = await reservePort();
  const args = [mode, String(port)];
  let scheme = 'http';
  let clientOptions = {};
  if (secure) {
    args.push(certificate, key);
    scheme = 'https';
    clientOptions = { rejectUnauthorized: false };
  }
  const child = spawn(binary, args, {
    env: { ...process.env, SILLY_H2_TEST_LIMITS: '1' },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  try {
    await awaitListener(port, child);
    const session = http2.connect(`${scheme}://127.0.0.1:${port}`, clientOptions);
    session.setTimeout(4000, () => session.destroy());
    try {
      const [settings] = await once(session, 'remoteSettings');
      assert.equal(settings.maxConcurrentStreams, 4);
      assert.equal(settings.initialWindowSize, 32768);
      const uploadRequest = upload(session, 'configured worker');
      const result = collect(uploadRequest.request);
      uploadRequest.request.end(uploadRequest.bytes);
      assertHealth(await get(session));
      assert.equal((await result).headers[':status'], 201);
      const longName = 'b'.repeat(40000);
      const buffered = upload(session, longName);
      const bufferedResult = collect(buffered.request);
      buffered.request.end(buffered.bytes);
      assert.equal(JSON.parse((await bufferedResult).body.toString()).name, longName);
    } finally {
      session.destroy();
    }
    console.log(`${mode}: selected H2 limits and request completion passed`);
  } finally { await stopChild(child); }
}

await configuredRuntime('http2', true);
await configuredRuntime('http2-runtime');
await configuredRuntime('http2-runtime-executor');

async function configuredLargeWindow() {
  const port = await reservePort();
  const child = spawn(binary, ['http2-stream', String(port)], {
    env: { ...process.env, SILLY_H2_TEST_LIMITS: '3' },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  try {
    await awaitListener(port, child);
    await configuredCredit(port);
  } finally { await stopChild(child); }
}
await configuredLargeWindow();

async function configuredMixedListeners() {
  const firstPort = await reservePort();
  const secondPort = await reservePort();
  const child = spawn(binary, ['http2-runtime-shared', String(firstPort), certificate, key, String(secondPort)], {
    env: { ...process.env, SILLY_H2_TEST_LIMITS: '4' },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  try {
    await awaitListener(firstPort, child);
    await awaitListener(secondPort, child);
    const first = http2.connect(`https://127.0.0.1:${firstPort}`, { rejectUnauthorized: false });
    const second = http2.connect(`https://127.0.0.1:${secondPort}`, { rejectUnauthorized: false });
    try {
      const [[a], [b]] = await Promise.all([once(first, 'remoteSettings'), once(second, 'remoteSettings')]);
      assert.equal(a.maxConcurrentStreams, 2);
      assert.equal(a.initialWindowSize, 65535);
      assert.equal(b.maxConcurrentStreams, 4);
      assert.equal(b.initialWindowSize, 32768);
      for (const result of await Promise.all([get(first), get(second)])) assertHealth(result);
    } finally { first.destroy(); second.destroy(); }
    console.log('Mixed H2 runtime listeners retained distinct selected policy settings');
  } finally { await stopChild(child); }
}
await configuredMixedListeners();

async function configuredSingleExecutor() {
  const port = await reservePort();
  const child = spawn(binary, ['http2-runtime-executor', String(port)], {
    env: { ...process.env, SILLY_H2_TEST_LIMITS: '5' },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  try {
    await awaitListener(port, child);
    await configuredExecutorSerial(port);
  } finally { await stopChild(child); }
}
await configuredSingleExecutor();

async function configuredBudget() {
  const port = await reservePort();
  const rejected = spawn(binary, ['http2', String(port)], {
    env: { ...process.env, SILLY_H2_TEST_LIMITS: '6' },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  try {
    let timer;
    const code = await Promise.race([
      once(rejected, 'exit').then(([result]) => result),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('budget rejection deadline')), 3000); }),
    ]).finally(() => clearTimeout(timer));
    assert.equal(code, 1);
  } finally { await stopChild(rejected); }
  const accepted = spawn(binary, ['http2', String(port)], {
    env: { ...process.env, SILLY_H2_TEST_LIMITS: '7', SILLY_H2_TEST_OBSERVATIONS: '1' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const logs = captureLogs(accepted);
  try {
    await awaitListener(port, accepted);
    const session = http2.connect(`http://127.0.0.1:${port}`);
    try { assertHealth(await get(session)); } finally { session.destroy(); }
    await delay(100);
    assert.match(logs(), /h2 test storage.*stream_slots=4.*request_bytes=33554432.*response_bytes=33554432/);
    console.log('Exact checked owner budget served requests; one-byte shortfall rejected startup');
  } finally { await stopChild(accepted); }
}
await configuredBudget();

async function upgradeScenario(mode, short = false) {
  const port = await reservePort();
  const child = spawn(binary, [mode, String(port)], {
    env: { ...process.env, ...(short ? { SILLY_H2_TEST_UPGRADE: 'short' } : {}) },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  try {
    await awaitListener(port, child);
    await legacyUpgrade(port, false, true, true);
    await legacyUpgrade(port);
    await legacyUpgrade(port, true, true);
    console.log(`${mode}: legacy upgrade, persisted H1 and stream-one handoff passed`);
  } finally {
    await stopChild(child);
  }
}

async function drainScenario(mode, positive, secure = false) {
  const port = await reservePort();
  const args = [mode, String(port), ...(secure ? [certificate, key] : [])];
  const child = spawn(binary, args, {
    env: { ...process.env, SILLY_H2_TEST_DRAIN: positive ? 'positive' : 'zero' },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  try {
    await awaitListener(port, child);
    const exit = once(child, 'exit');
    await gracefulDrain(port, () => child.kill('SIGTERM'), positive, secure);
    let timer;
    const [code] = await Promise.race([exit, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('graceful drain exit deadline')), 5000);
    })]).finally(() => clearTimeout(timer));
    assert.equal(code, 0);
    console.log(`${mode}: graceful ${positive ? 'positive timeout' : 'peer closure'} passed`);
  } finally {
    await stopChild(child);
  }
}

await upgradeScenario('http2');
await upgradeScenario('http2-runtime');
await upgradeScenario('http2', true);

async function disabledUpgradeScenario() {
  const port = await reservePort();
  const child = spawn(binary, ['http2', String(port)], {
    env: { ...process.env, SILLY_H2_TEST_UPGRADE: 'off' },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  try {
    await awaitListener(port, child);
    await persistentHttp1(`http://127.0.0.1:${port}`, true);
    const session = http2.connect(`http://127.0.0.1:${port}`);
    try { assertHealth(await get(session)); } finally { session.destroy(); }
  } finally { await stopChild(child); }
}
await disabledUpgradeScenario();
await drainScenario('http2', true);
await drainScenario('http2-runtime', false);
await drainScenario('http2-runtime-executor', true, true);
