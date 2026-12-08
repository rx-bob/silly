import assert from 'node:assert/strict';
import http2 from 'node:http2';
import { setTimeout as delay } from 'node:timers/promises';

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
    const result = await new Promise((resolve, reject) => {
      const request = session.request({ ':path': path });
      let headers, trailers;
      const chunks = [];
      request.on('response', value => { headers = value; });
      request.on('trailers', value => { trailers = value; });
      let bytes = 0;
      request.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > 2) {
          request.destroy(new Error('proxy trailer fixture body cap'));
          return;
        }
        chunks.push(chunk);
      });
      request.on('error', reject);
      request.on('end', () => resolve({ headers, trailers, body: Buffer.concat(chunks).toString() }));
      request.end();
    });
    assert.equal(result.headers[':status'], 200, path);
    assert.equal(result.body, body, path);
    assert.equal(result.trailers['x-backend-trailer'], expected, path);
    assert.equal(result.trailers['x-hop'], undefined, path);
  }
  const timed = await new Promise((resolve, reject) => {
    const request = session.request({ ':path': '/timing' });
    let headers, trailers;
    const chunks = [];
    request.on('response', value => { headers = value; });
    request.on('trailers', value => { trailers = value; });
    request.on('data', chunk => chunks.push(chunk));
    request.on('error', reject);
    request.on('end', () => resolve({ headers, trailers, body: Buffer.concat(chunks).toString() }));
    request.end();
  });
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
  const uploaded = await new Promise((resolve,reject) => {
    const body = 'native timing upload';
    const request = session.request({ ':method':'POST', ':path':'/timing-upload',
      'content-length':String(Buffer.byteLength(body)) });
    let headers, trailers;
    let returned = '';
    request.on('response', value => { headers=value; });
    request.on('trailers', value => { trailers=value; });
    request.on('data', value => { returned += value; });
    request.on('error',reject);
    request.on('end',()=>resolve({headers,trailers,returned}));
    request.end(body);
  });
  assert.equal(uploaded.returned,'firstlast');
  assert.match(uploaded.headers['server-timing'],/proxy.request;dur=\d+/);
  assert.match(uploaded.trailers['server-timing'],/proxy.total;dur=\d+/);
  console.log('timed H2 upload passed');
  // A held downstream DATA window must not extend a completed upstream phase.
  const slow = http2.connect(`http://127.0.0.1:${process.argv[2]}`,{settings:{initialWindowSize:0}});
  try {
    let trailers;
    const request = slow.request({':path':'/timing'});
    const head = new Promise(resolve=>request.once('response',resolve));
    const complete = new Promise((resolve,reject)=>{
      request.on('trailers',value=>{trailers=value;});
      request.on('data',()=>{});
      request.on('end',resolve);
      request.on('error',reject);
    });
    request.end();
    await head;
    await delay(300);
    slow.settings({initialWindowSize:65535});
    await complete;
    const down = /(?:^|, )response;dur=(\d+)/.exec(trailers['server-timing']);
    const up = /proxy.response;dur=(\d+)/.exec(trailers['server-timing']);
    assert(down && up && Number(down[1]) >= 250 && Number(up[1]) + 100 < Number(down[1]));
  } finally {slow.destroy();}

  const off = await new Promise((resolve, reject) => {
    const request = session.request({ ':path': '/timing-off' });
    let headers, trailers;
    request.on('response', value => { headers = value; });
    request.on('trailers', value => { trailers = value; });
    request.on('data', () => {});
    request.on('error', reject);
    request.on('end', () => resolve({ headers, trailers }));
    request.end();
  });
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
