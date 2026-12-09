import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { writeFileSync, unlinkSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import net from 'node:net';
import { stopChild, captureLogs, captureBody, reservePort, awaitListener } from './support.mjs';
import { hintUpgrade, hintZeroCredit, hintFragmented } from './frames.mjs';

const [binary, certificate, key, directory] = process.argv.slice(2);
const gate = directory + '/hint-release';
const first = '</a.css>; rel=preload; as=style';
const second = '</b.js>; rel=preload; as=script';
const configured = '</configured.css>; rel=preload; as=style';
const HINTS_MAX = 8;

async function withServer(mode, selector, secure, exercise) {
  const port = await reservePort();
  const args = [mode, String(port), ...(secure ? [certificate, key] : [])];
  const child = spawn(binary, args, {env: {...process.env, SILLY_TEST_INFORMATIONAL: selector, SILLY_TEST_HINT_GATE: gate}, stdio: ['ignore', 'ignore', 'pipe']});
  const logs = captureLogs(child);
  try {
    await awaitListener(port, child);
    await exercise(port, secure);
  } catch (error) {
    console.error(logs());
    throw error;
  } finally {
    await stopChild(child);
    try { unlinkSync(gate); } catch {}
  }
}

function h1(port, secure, path, opt, releaseAfter = 0, agent = undefined, method = 'GET') {
  return new Promise((resolve, reject) => {
    const hints = [];
    const rewrites = [];
    const headers = ['Host', 'localhost'];
    for (const value of opt) headers.push('No-Early-Hints', value);
    const request = (secure ? https : http).request({hostname: '127.0.0.1', port, path, method, headers, rejectUnauthorized: false, agent}, response => {
      const parts = [];
      captureBody(response, parts, reject);
      response.on('end', () => resolve({hints, rewrites, final: response.statusCode, body: Buffer.concat(parts).toString(), headers: response.headers}));
    });
    request.on('information', section => {
      const links = [];
      for (let index = 0; index < section.rawHeaders.length; index += 2) {
        if (section.rawHeaders[index].toLowerCase() === 'link') links.push(section.rawHeaders[index + 1]);
      }
      assert(hints.length < HINTS_MAX);
      hints.push([section.statusCode, links]);
      rewrites.push(section.headers["x-held-early"]);
      if (hints.length === releaseAfter) writeFileSync(gate, 'release');
    });
    request.setTimeout(5000, () => request.destroy(new Error('hint HTTP/1 deadline')));
    request.on('error', reject);
    request.end();
  });
}

async function h2(port, secure, path, opt, releaseAfter = 0, agent = undefined, method = 'GET') {
  const session = http2.connect((secure ? 'https' : 'http') + '://127.0.0.1:' + port, {rejectUnauthorized: false, servername: 'localhost'});
  try {
    return await new Promise((resolve, reject) => {
      const hints = [];
      const rewrites = [];
      const request = session.request({':method': method, ':path': path, ...(opt.length ? {'no-early-hints': opt} : {})});
      const parts = [];
      let headers;
      request.on('headers', section => {
        const links = section.link ? section.link.split(', ') : [];
        assert(hints.length < HINTS_MAX);
        hints.push([section[':status'], links]);
        rewrites.push(section["x-held-early"]);
        if (hints.length === releaseAfter) writeFileSync(gate, 'release');
      });
      request.on('response', value => { headers = value; });
      captureBody(request, parts, reject);
      request.on('end', () => resolve({hints, rewrites, final: headers[':status'], body: Buffer.concat(parts).toString(), headers}));
      request.on('error', reject);
      request.setTimeout(5000, () => request.destroy(new Error('hint HTTP/2 deadline')));
      request.end();
    });
  } finally {
    session.destroy();
  }
}

function assertFinal(result, hints, body = 'hint-final') {
  assert.equal(result.final, 200);
  assert.equal(result.body, body);
  assert.deepEqual(result.hints, hints);
  assert.equal(result.headers.link, undefined);
}

for (const secure of [false, true]) {
  for (const selector of ['all', 'default', 'none']) {
    await withServer('http2', selector, secure, async (port, ssl) => {
      for (const [opt, suppressed] of [[[], false], [['1'], true], [['0'], false], [['01'], false], [['0', '1'], false], [['1', '0'], true]]) {
        const expected = [[103, [first, second, configured]], [102, []]];
        assertFinal(await h1(port, ssl, '/hint', opt), selector === 'all' && !suppressed ? expected : []);
        assertFinal(await h2(port, ssl, '/hint', opt), selector !== 'none' && !suppressed ? expected : []);
      }
      if (selector === 'all') {
        assertFinal(await h1(port, ssl, '/hint', [], 0, undefined, 'HEAD'), [[103, [first, second]], [102, []]], '');
        assertFinal(await h2(port, ssl, '/hint', [], 0, undefined, 'HEAD'), [[103, [first, second]], [102, []]], '');
        const agent = ssl ? new https.Agent({keepAlive: true, maxSockets: 1, rejectUnauthorized: false}) : new http.Agent({keepAlive: true, maxSockets: 1});
        try {
          assertFinal(await h1(port, ssl, '/hint', [], 0, agent), [[103, [first, second, configured]], [102, []]]);
          assertFinal(await h1(port, ssl, '/healthz', [], 0, agent), [], 'ok');
        } finally { agent.destroy(); }
        assertFinal(await h1(port, ssl, '/hint-configured-final', []), [], 'ok');
        for (const protocol of [h1, h2]) {
          const failed = await protocol(port, ssl, '/hint-failed', []);
          assert.equal(failed.final, 500);
          assert.deepEqual(failed.hints, [[103, [first, second]], [102, []]]);
        }
        assertFinal(await h2(port, ssl, '/hint-configured-final', []), [], 'ok');
        const admission = await new Promise((resolve, reject) => {
          const statuses = [];
          const req = (ssl ? https : http).request({hostname: '127.0.0.1', port, method: 'POST', path: '/hint-expect',
            headers: {'Expect': '100-continue', 'Content-Length': '2'}, rejectUnauthorized: false}, response => {
            response.resume(); response.on('end', () => resolve([statuses, response.statusCode]));
          });
          req.on('continue', () => req.end('ok'));
          req.on('information', section => statuses.push(section.statusCode));
          req.on('error', reject);
          req.setTimeout(5000, () => req.destroy(new Error('admission deadline')));
          req.flushHeaders();
        });
        assert.deepEqual(admission, [[100, 103, 102], 200]);
        await hintZeroCredit(port, ssl);
        await hintFragmented(port, ssl);
      }
      if (selector === 'default' && !ssl) await hintUpgrade(port);
      if (!ssl) {
        const wire = await new Promise((resolve, reject) => {
          const socket = net.connect(port, '127.0.0.1', () => socket.write('GET /hint HTTP/1.0\r\nHost: localhost\r\n\r\n'));
          const parts = [];
          captureBody(socket, parts, reject);
          socket.on('end', () => resolve(Buffer.concat(parts).toString()));
          socket.setTimeout(5000, () => socket.destroy(new Error('HTTP/1.0 deadline')));
          socket.on('error', reject);
        });
        assert.match(wire, /^HTTP\/1\.0 200/);
      }
    });
  }
  for (const protocol of [h1, h2]) {
    await withServer('http2-runtime-executor', 'all', secure, async (port, ssl) => {
      const held = await protocol(port, ssl, '/hint-held', [], 1);
      assertFinal(held, [[103, [first, second, configured]], [102, []]]);
      assert.deepEqual(held.rewrites, ['once', undefined]);
      assert.equal(held.headers['x-held-final'], 'once');
      assert.equal(held.headers['x-held-early'], undefined);
      assertFinal(await protocol(port, ssl, '/hint', []), [[103, [first, second]], [102, []]]);
      unlinkSync(gate);
      assertFinal(await protocol(port, ssl, '/hint-serialized', [], 1), [[103, [first, second]], [102, []]]);
    });
    await withServer('http2-stream', 'all', secure, async (port, ssl) => {
      assertFinal(await protocol(port, ssl, '/hint-deferred', [], 2), [[103, [configured]], [103, [first, second, configured]]], 'deferred');
    });
  }
}
console.log('informational selector matrix, held lane and deferred gates passed');
