import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { once } from 'node:events';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { awaitListener, captureLogs, reservePort, stopChild } from './support.mjs';

const [binary, cert, key, caFile] = process.argv.slice(2);
const ca = readFileSync(caFile);

function metric(value, name) {
  const match = (value ?? '').match(new RegExp('(?:^|, )' + name + ';dur=(\\d+)(?:,|$)'));
  assert(match, 'missing timing metric ' + name + ': ' + value);
  return Number(match[1]);
}

async function verify(mode, secure) {
  const port = await reservePort();
  const temp = mkdtempSync(join(tmpdir(),'silly-timing-pipeline-'));
  const gate = join(temp,'release');
  const child = spawn(binary, [mode, String(port), ...(secure ? [cert, key] : [])], {
    env: { ...process.env, SILLY_TEST_SERVER_TIMING: '1',
      ...(mode === 'http2-runtime-executor' ? { SILLY_TEST_HINT_GATE:gate, SILLY_TEST_INFORMATIONAL:'all'} : {}) },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const logs = captureLogs(child);
  const protocol = secure ? https : http;
  const agent = new protocol.Agent({ keepAlive: true, maxSockets: 1, ca,
    ...(secure ? { servername: 'localhost', ALPNProtocols: ['http/1.1'] } : {}) });
  let socket;
  function request(path, method = 'GET') {
    return new Promise((resolve, reject) => {
      const interims = [];
      const req = protocol.request({
        host: '127.0.0.1', port, path, method, agent,
        ...(secure ? { ca, servername: 'localhost', ALPNProtocols: ['http/1.1'] } : {}),
      }, res => {
        if (secure) {
          assert(res.socket.authorized);
          assert.equal(res.socket.alpnProtocol, 'http/1.1');
        }
        if (socket) assert.equal(res.socket, socket, 'same socket expected');
        else socket = res.socket;
        const chunks = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers,
          trailers: res.trailers, interims, body: Buffer.concat(chunks).toString() }));
        res.on('error', reject);
      });
      req.on('information', info => interims.push(info));
      req.setTimeout(5000, () => req.destroy(new Error('timing response deadline')));
      req.on('error', reject);
      req.end();
    });
  }
  try {
    await awaitListener(port, child);
    const fixed = await request('/healthz');
    assert.equal(fixed.status, 200);
    assert.equal(fixed.body, 'ok');
    assert.equal(fixed.headers['content-length'], '2');
    assert.equal(fixed.trailers['server-timing'], undefined);
    for (const name of ['connect', 'request-header', 'request-body', 'request-total', 'process']) {
      metric(fixed.headers['server-timing'], name);
    }
    const enforced = await request('/timing-enforce');
    assert.equal(enforced.body, 'ok');
    assert.equal(enforced.headers['content-length'], undefined);
    assert.equal(enforced.headers['transfer-encoding'], 'chunked');
    metric(enforced.trailers['server-timing'], 'response');
    metric(enforced.trailers['server-timing'], 'total');
    const empty = await request('/timing-enforce/empty');
    assert.equal(empty.body, '');
    assert.equal(empty.headers['transfer-encoding'], 'chunked');
    metric(empty.trailers['server-timing'], 'response');
    const head = await request('/timing-enforce', 'HEAD');
    assert.equal(head.body, '');
    assert.equal(head.headers['content-length'], '2');
    assert.equal(head.trailers['server-timing'], undefined);
    metric(head.headers['server-timing'], 'process');
    for (const status of [204, 205, 304]) {
      const result = await request('/timing-enforce/' + status);
      assert.equal(result.status,status);
      assert.equal(result.body,'');
      assert.equal(result.headers['transfer-encoding'],undefined);
      assert.equal(result.trailers['server-timing'],undefined);
      metric(result.headers['server-timing'],'process');
    }
    const off = await request('/timing-off');
    assert.equal(off.headers['server-timing'], undefined);
    assert.equal(off.trailers['server-timing'], undefined);
    const app = await request('/trailers');
    assert.equal(app.trailers['x-job-result'], 'ready');
    metric(app.trailers['server-timing'], 'response');
    const combined = await request('/timing-hint-trailers');
    assert.equal(combined.body,'hint-trailers');
    assert.equal(combined.trailers['x-job-result'],'ready');
    metric(combined.trailers['server-timing'],'response');
    assert.equal(combined.interims.some(info=>info.statusCode===103),mode==='http2-runtime-executor');
    assert(combined.interims.every(info=>info.headers['server-timing']===undefined));
    if (mode === 'http2-stream') {
      const streamed = await request('/stream-trailers');
      metric(streamed.trailers['server-timing'], 'response');
      const deferred = await request('/deferred');
      metric(deferred.headers['server-timing'], 'process');
      assert.equal(deferred.headers['content-length'],'8');
      assert.equal(deferred.trailers['server-timing'],undefined);
      const forced = await request('/timing-enforce/deferred');
      assert.equal(forced.headers['transfer-encoding'],'chunked');
      metric(forced.trailers['server-timing'],'response');
      const missing = await request('/timing-enforce/missing-stream');
      assert.equal(missing.status,404);
      assert.equal(missing.headers['transfer-encoding'],'chunked');
      metric(missing.trailers['server-timing'],'response');
    }
    if (!secure && mode === 'http2') {
      const raw = net.connect(port,'127.0.0.1');
      try {
        await once(raw,'connect');
        raw.end('GET /timing-enforce HTTP/1.0\r\n\r\n');
        const chunks = [];
        for await (const chunk of raw) chunks.push(chunk);
        const response = Buffer.concat(chunks).toString();
        assert.match(response,/^HTTP\/1\.0 200 /);
        assert.match(response,/Content-Length: 2/);
        assert.match(response,/Server-Timing: .*process;dur=\d+/);
        assert(!response.includes('Transfer-Encoding:'));
      } finally { raw.destroy(); }
    }
    if (mode === 'http2-runtime-executor') {
      const raw = net.connect(port,'127.0.0.1');
      try {
        await once(raw,'connect');
        raw.write('GET /hint-held HTTP/1.1\r\nHost: localhost\r\n\r\nGET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n');
        await delay(150);
        writeFileSync(gate,'');
        const chunks = [];
        for await (const chunk of raw) chunks.push(chunk);
        const data = Buffer.concat(chunks).toString();
        const heads = data.match(/HTTP\/1\.1 200 OK[\s\S]*?\r\n\r\n/g);
        assert.equal(heads?.length,2);
        const held = /process;dur=(\d+)/.exec(heads[0]);
        const pipeline = /request-header;dur=(\d+)/.exec(heads[1]);
        assert(held && Number(held[1])>=100 && pipeline && Number(pipeline[1])>=100);
      } finally { raw.destroy(); }
    }
    console.log('server-timing H1 framing, persistence and trailers', mode, secure ? 'TLS with CA/ALPN' : 'plain');
  } finally {
    agent.destroy();
    await stopChild(child);
    logs();
    rmSync(temp,{recursive:true,force:true});
  }
}

await verify('http2', true);
await verify('http2', false);
await verify('http2-stream', false);
await verify('http2-runtime-executor', false);
