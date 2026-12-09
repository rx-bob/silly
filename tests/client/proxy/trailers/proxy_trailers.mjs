import assert from 'node:assert/strict';
import http2 from 'node:http2';

function collect(session, headers, limit, body, onHeaders) {
  return new Promise((resolve, reject) => {
    const request = session.request(headers);
    let response, trailers;
    const chunks = [];
    let bytes = 0;
    request.on('response', value => {
      response = value;
      if (onHeaders) onHeaders();
    });
    request.on('trailers', value => { trailers = value; });
    request.on('data', chunk => {
      bytes += chunk.length;
      if (bytes > limit) {
        request.destroy(new Error('proxy trailer fixture body cap'));
        return;
      }
      chunks.push(chunk);
    });
    request.on('error', reject);
    request.on('end', () => resolve({ headers: response, trailers, body: Buffer.concat(chunks).toString() }));
    request.end(body);
  });
}

const session = http2.connect(`http://127.0.0.1:${process.argv[2]}`);
session.setTimeout(5000, () => session.destroy(new Error('proxy trailer deadline')));
try {
  for (const [path, expected, body] of [
    ['/trailers', 'bar, baz', 'ok'],
    ['/unannounced-trailers', 'bar', 'ok'],
    ['/inspect-unannounced-trailers', 'bar', 'ok'],
    ['/empty-trailers', 'bar', ''],
    ['/connection-trailers', 'bar', 'ok'],
  ]) {
    const result = await collect(session, { ':path': path }, body.length);
    assert.equal(result.headers[':status'], 200, path);
    assert.equal(result.headers['x-proxy-rewrite'], 'once', path);
    assert.equal(result.body, body, path);
    assert.equal(result.trailers['x-backend-trailer'], expected, path);
    assert.equal(result.trailers['x-hop'], undefined, path);
  }
  let goaway = false;
  session.on('goaway', () => { goaway = true; });
  const coupled = await collect(session, { ':path': '/coupled/connection-trailers' }, 2);
  const sibling = await collect(session, { ':path': '/coupled/health' }, 7);
  assert.equal(coupled.headers[':status'], 200);
  assert.equal(coupled.headers.connection, undefined);
  assert.equal(coupled.body, 'ok');
  assert.equal(coupled.trailers['x-backend-trailer'], 'bar');
  assert.equal(sibling.body, 'healthy');
  assert.equal(sibling.headers[':status'], 200);
  const afterClose = await collect(session, { ':path': '/health' }, 7);
  assert.equal(afterClose.body, 'healthy');
  assert.equal(goaway, false);
  const timed = await collect(session, { ':path': '/timing' }, 9);
  assert.equal(timed.headers[':status'], 200);
  assert.equal(timed.body, 'firstlast');
  for (const name of ['upstream', 'proxy.idle', 'proxy.connect', 'proxy.request', 'proxy.process']) {
    assert.ok(timed.headers['server-timing']?.includes(name), `missing ${name} header metric`);
  }
  for (const name of ['upstream-trailer', 'proxy.response', 'proxy.total']) {
    assert.ok(timed.trailers['server-timing']?.includes(name), `missing ${name} trailer metric`);
  }
  assert.equal(timed.trailers['x-upstream-trailer'], 'received');
  console.log('timed H2 GET passed');
  const body = 'native timing upload';
  const uploaded = await collect(session, {
    ':method': 'POST', ':path': '/timing-upload',
    'content-length': String(Buffer.byteLength(body)),
  }, 9, body);
  assert.equal(uploaded.body, 'firstlast');
  assert.match(uploaded.headers['server-timing'],/proxy.request;dur=\d+/);
  assert.match(uploaded.trailers['server-timing'],/proxy.total;dur=\d+/);
  console.log('timed H2 upload passed');
  const slow = http2.connect(`http://127.0.0.1:${process.argv[2]}`, { settings: { initialWindowSize: 0 } });
  slow.setTimeout(5000, () => slow.destroy(new Error('proxy timing window deadline')));
  let restore;
  try {
    const held = await collect(slow, { ':path': '/timing' }, 9, undefined, () => {
      restore = setTimeout(() => {
        if (!slow.destroyed) slow.settings({ initialWindowSize: 65535 });
      }, 300);
    });
    assert.equal(held.body, 'firstlast');
    const down = /(?:^|, )response;dur=(\d+)/.exec(held.trailers['server-timing']);
    const up = /proxy.response;dur=(\d+)/.exec(held.trailers['server-timing']);
    assert(down && up && Number(down[1]) >= 250 && Number(up[1]) + 100 < Number(down[1]));
  } finally {
    clearTimeout(restore);
    slow.destroy();
  }

  const off = await collect(session, { ':path': '/timing-off' }, 9);
  assert.ok(off.headers['server-timing']?.includes('upstream;dur=7'));
  for (const name of ['connect', 'request-header', 'request-body', 'request-total', 'process']) {
    assert.equal(off.headers['server-timing']?.includes(`${name};dur=`) ?? false, false);
  }
  assert.equal(off.headers['server-timing']?.includes('proxy.'), false);
  assert.ok(off.trailers['server-timing']?.includes('upstream-trailer;dur=11'));
  for (const name of ['response', 'total']) {
    assert.equal(off.trailers['server-timing']?.includes(`${name};dur=`) ?? false, false);
  }
  assert.equal(off.trailers['server-timing']?.includes('proxy.'), false);
} finally {
  session.destroy();
}
console.log('HTTP/1 upstream to HTTP/2 downstream trailers passed');
