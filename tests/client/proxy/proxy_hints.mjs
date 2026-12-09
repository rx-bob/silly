import assert from 'node:assert/strict';
import http2 from 'node:http2';

const [port, origin, policy] = process.argv.slice(2);
const session = http2.connect(`http://127.0.0.1:${port}`);
session.setTimeout(8000, () => session.destroy(new Error('proxy hints deadline')));
const enabled = policy !== 'none';

async function requestHints(path, optout, expected) {
  const configured = path === '/hints-configured-gated';
  const failed = path.endsWith('error');
  const gated = path.endsWith('gated') || failed;
  const result = await new Promise((resolve, reject) => {
    const request = session.request({ ':path': path, ...(optout ? { 'no-early-hints': '1' } : {}) });
    const heads = [], chunks = [];
    let headers, trailers, acknowledged = false;
    let bytes = 0;
    request.on('headers', value => {
      assert(heads.length < 8);
      heads.push(value);
      if (heads.length === (configured ? 5 : 3) && gated) {
        acknowledged = true;
        fetch(`http://127.0.0.1:${origin}/hints-release`).then(response => {
          assert.equal(response.status, 200);
          return response.text();
        }).catch(reject);
      }
    });
    request.on('response', value => { headers = value; });
    request.on('trailers', value => { trailers = value; });
    request.on('data', chunk => {
      if (chunk.length > 65536 - bytes) {
        reject(new Error('fixture body capture limit exceeded'));
        request.destroy();
        return;
      }
      bytes += chunk.length;
      chunks.push(chunk);
    });
    request.on('error', reject);
    request.on('end', () => resolve({ heads, headers, trailers, acknowledged, body: Buffer.concat(chunks).toString() }));
    request.end();
  });
  assert.equal(result.headers[':status'], failed ? 502 : 200);
  assert.equal(result.headers['x-proxy-rewrite'], 'once');
  assert.equal(result.headers['x-proxy-early'], undefined);
  if (failed) {
    assert.deepEqual(result.heads.map(head => head[':status']), [103, 103, 102]);
    assert(result.acknowledged);
    assert.equal(result.headers.link, undefined);
    return;
  }
  assert.equal(result.headers['x-final'], 'only');
  assert.equal(result.headers.link, undefined);
  assert.equal(result.body, 'ok');
  assert.equal(result.trailers['x-backend-trailer'], 'end');
  assert.deepEqual(result.heads.map(head => head[':status']), expected ? (configured ? [103, 103, 103, 103, 102] : [103, 103, 102]) : []);
  if (expected) {
    if (configured) {
      assert.equal(result.heads[0].link, '</configured>');
      assert.equal(result.heads[1].link, '</configured>');
      assert.equal(result.heads[2].link, '</one>, </two>, </configured>');
      assert.equal(result.heads[3].link, '</three>, </configured>');
      assert.equal(result.heads[4].link, undefined);
    } else {
      assert.equal(result.heads[0].link, '</one>, </two>');
      assert.equal(result.heads[1].link, '</three>');
      assert.equal(result.heads[2].link, undefined);
    }
    for (const head of result.heads) {
      assert.equal(head['x-remove'], undefined);
      assert.equal(head['x-proxy-early'], configured && head[':status'] === 103 ? 'once' : undefined);
      assert.equal(head['x-proxy-rewrite'], undefined);
    }
  }
  if (gated) assert(result.acknowledged);
}
try {
  await requestHints(enabled ? '/hints-gated' : '/hints', false, enabled);
  if (enabled) {
    await requestHints('/hints-configured-gated', false, true);
    await requestHints('/hints-error', false, true);
  }
  await requestHints('/hints', true, false);
  await requestHints('/hints', false, enabled);
} finally {
  session.destroy();
}
console.log('HTTP/1 upstream informational to HTTP/2 downstream passed');
