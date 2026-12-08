import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import http2 from 'node:http2';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { awaitListener, captureLogs, captureBody, reservePort, stopChild } from './support.mjs';
import { timingCredit, timingFragmented, timingUpgrade, timingPeerLimit, timingLargeTrailer } from './frames.mjs';

const [binary, cert, key, caFile] = process.argv.slice(2);
const ca = readFileSync(caFile);
function collect(session, path, method = 'GET') {
  return new Promise((resolve, reject) => {
    const req = session.request({ ':path': path, ':method': method });
    let head, trailers;
    const interims = [];
    const chunks = [];
    req.on('response', val => { head = val; });
    req.on('headers', val => {
      if (interims.length === 8) {
        req.destroy(new Error('fixture interim count limit exceeded'));
        return;
      }
      interims.push(val);
    });
    req.on('trailers', val => { trailers = val; });
    captureBody(req, chunks, reject);
    req.on('end', () => resolve({ head, trailers, interims, body: Buffer.concat(chunks).toString() }));
    req.on('error', reject);
    req.end();
  });
}

function timing(result, body, length) {
  assert.equal(result.head[':status'], 200);
  assert.equal(result.body, body);
  if (length !== undefined) assert.equal(result.head['content-length'], String(length));
  assert.equal(result.head['transfer-encoding'], undefined);
  for (const name of ['connect', 'request-header', 'request-body', 'request-total', 'process'])
    assert.match(result.head['server-timing'], new RegExp(name + ';dur=\\d+'));
  assert.match(result.trailers['server-timing'], /response;dur=\d+, total;dur=\d+/);
}

async function h1SameListener(port) {
  const agent = new https.Agent({ keepAlive: true, maxSockets: 1, ca, servername: 'localhost', ALPNProtocols: ['http/1.1'] });
  let socket;
  try {
    for (const path of ['/healthz', '/timing-enforce']) {
      await new Promise((resolve, reject) => {
        const req = https.get({ host: '127.0.0.1', port, path, agent, ca, servername: 'localhost',
          ALPNProtocols: ['http/1.1'] }, res => {
          assert.equal(res.socket.alpnProtocol, 'http/1.1');
          assert(res.socket.authorized);
          if (socket) assert.equal(res.socket, socket);
          socket = res.socket;
          assert.match(res.headers['server-timing'], /process;dur=\d+/);
          res.resume();
          res.on('end', () => {
            if (path === '/healthz') assert.equal(res.trailers['server-timing'], undefined);
            else assert.match(res.trailers['server-timing'], /response;dur=\d+/);
            resolve();
          });
        });
        req.setTimeout(5000, () => req.destroy(new Error('timing response deadline')));
        req.on('error', reject);
      });
    }
  } finally { agent.destroy(); }
}

async function verify(mode, secure) {
  const port = await reservePort();
  const child = spawn(binary, [mode, String(port), ...(secure ? [cert, key] : [])], {
    env: { ...process.env, SILLY_TEST_SERVER_TIMING: '1', SILLY_H2_TEST_LIMITS: '1', SILLY_TEST_INFORMATIONAL: 'all',
      SILLY_TEST_TIMING_SMALL: mode === 'http2' ? '1' : '0' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const logs = captureLogs(child);
  let session;
  try {
    await awaitListener(port, child);
    session = http2.connect((secure ? 'https' : 'http') + '://127.0.0.1:' + port,
      secure ? { ca, servername: 'localhost', rejectUnauthorized: true } : {});
    session.setTimeout(6000, () => session.destroy(new Error('timing timeout')));
    await once(session, 'connect');
    if (secure) {
      assert.equal(session.alpnProtocol, 'h2');
      assert(session.socket.authorized);
    }
    const [a, b] = await Promise.all([collect(session, '/healthz'), collect(session, '/timing-enforce')]);
    timing(a, 'ok', 2);
    timing(b, 'ok', 2);
    timing(await collect(session, '/timing-enforce/empty'), '', 0);
    const head = await collect(session,'/timing-enforce','HEAD');
    assert.equal(head.body,'');
    assert.equal(head.head['content-length'],'2');
    assert.equal(head.trailers,undefined);
    for (const status of [204,205,304]) {
      const result = await collect(session,'/timing-enforce/' + status);
      assert.equal(result.head[':status'],status);
      assert.equal(result.body,'');
      assert.equal(result.trailers,undefined);
      assert.match(result.head['server-timing'], /process;dur=\d+/);
    }
    const off = await collect(session, '/timing-off');
    assert.equal(off.head['server-timing'], undefined);
    assert.equal(off.trailers, undefined);
    const app = await collect(session, '/trailers');
    timing(app, 'ok', 2);
    assert.equal(app.trailers['x-job-result'], 'ready');
    const hintTrailers = await collect(session,'/timing-hint-trailers');
    timing(hintTrailers,'hint-trailers',13);
    assert.equal(hintTrailers.trailers['x-job-result'],'ready');
    assert(hintTrailers.interims.some(block=>block[':status']===103));
    assert(hintTrailers.interims.every(block=>block['server-timing']===undefined));
    if (mode !== 'http2-stream') {
      const hint = await collect(session, '/hint');
      timing(hint, 'hint-final', 10);
      assert(hint.interims.some(block => block[':status'] === 103));
      assert(hint.interims.every(block => block['server-timing'] === undefined));
    } else {
      const deferred = await collect(session, '/deferred');
      timing(deferred, 'deferred');
      const stream = await collect(session, '/stream-trailers');
      assert.match(stream.trailers['server-timing'], /response;dur=\d+/);
    }
    if (secure) await h1SameListener(port);
    else if (mode === 'http2') {
      await timingCredit(port);
      await timingFragmented(port);
      await timingUpgrade(port);
      await timingPeerLimit(port);
    }
    console.log('server-timing H2 head/trailers and overlap', mode, secure ? 'CA verified TLS + same listener H1' : 'cleartext');
  } finally {
    if (session) session.destroy();
    await stopChild(child);
    logs();
  }
}
await verify('http2', true);
await verify('http2', false);
await verify('http2-stream', false);
await verify('http2-runtime-executor', false);

async function budget(mode, enabled, small = false) {
  const port = await reservePort();
  const environment = { ...process.env, SILLY_TEST_SERVER_TIMING: enabled ? '1' : '0',
    SILLY_H2_TEST_OBSERVATIONS: '1', SILLY_TEST_TIMING_SMALL: small ? '1' : '0' };
  const rejected = spawn(binary, [mode, String(port)], {
    env: { ...environment, SILLY_H2_TEST_LIMITS: '6' }, stdio: ['ignore', 'ignore', 'pipe'],
  });
  captureLogs(rejected);
  try {
    let timer;
    const code = await Promise.race([
      once(rejected, 'exit').then(([result]) => result),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('budget deadline')), 5000); }),
    ]).finally(() => clearTimeout(timer));
    assert.equal(code,1);
  } finally { await stopChild(rejected); }
  const accepted = spawn(binary, [mode, String(port)], {
    env: { ...environment, SILLY_H2_TEST_LIMITS: '7' }, stdio: ['ignore', 'ignore', 'pipe'],
  });
  const readLogs = captureLogs(accepted);
  try {
    await awaitListener(port, accepted);
    const session = http2.connect('http://127.0.0.1:' + port);
    try {
      const result = await collect(session,'/healthz');
      assert.equal(result.body,'ok');
      if (enabled) timing(result,'ok',2);
      else assert.equal(result.head['server-timing'],undefined);
    } finally { session.destroy(); }
    if (enabled && mode === "http2" && !small) await timingLargeTrailer(port);
    const observed = readLogs();
    assert.match(observed, new RegExp('server timing storage.*transport=h1.*slots=' + (enabled ? (small ? 4 : 16) : 0)));
    assert.match(observed, new RegExp('server timing storage.*transport=h2.*slots=' + (enabled ? 4 : 0)));
    console.log('checked timing budget: exact accepted, one byte short rejected; sidecars', enabled ? 'enabled' : 'disabled', mode, small ? 'small owner' : 'default owner');
  } finally { await stopChild(accepted); }
}
for (const mode of ['http2','http2-runtime']) {
  await budget(mode, false);
  await budget(mode, true);
}

await budget('http2',false,true);
await budget('http2',true,true);
