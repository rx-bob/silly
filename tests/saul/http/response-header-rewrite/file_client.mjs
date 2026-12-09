import assert from 'node:assert/strict';
import http2 from 'node:http2';

const client = http2.connect(`http://127.0.0.1:${process.argv[2]}`);
client.setTimeout(5000, () => client.destroy(new Error('file rewrite fixture timeout')));

function request(path, method = 'GET', fields = {}) {
  return new Promise((resolve, reject) => {
    const stream = client.request({ ':path': path, ':method': method, ...fields });
    let headers;
    const interim = [];
    const chunks = [];
    stream.on('headers', value => { interim.push(value); });
    stream.on('response', value => { headers = value; });
    stream.on('data', chunk => { chunks.push(chunk); });
    stream.on('error', reject);
    stream.on('end', () => {
      assert.ok(headers);
      assert.equal(headers['x-file-rewrite'], 'once', path);
      assert.equal(headers['x-file-early'], undefined);
      resolve({ headers, interim, body: Buffer.concat(chunks).toString() });
    });
    stream.end();
  });
}

try {
  const [file, head, range, special] = await Promise.all([
    request('/asset.txt'),
    request('/asset.txt', 'HEAD'),
    request('/asset.txt', 'GET', { range: 'bytes=0-3' }),
    request('/special.txt'),
  ]);
  assert.equal(file.headers[':status'], 200);
  assert.equal(file.headers['x-file-mode'], undefined);
  assert.equal(special.headers[':status'], 200);
  assert.equal(special.headers['x-file-mode'], 'special');
  assert.equal(special.body, 'special file\n');
  assert.equal(special.interim.length, 1);
  assert.equal(special.interim[0][':status'], 103);
  assert.equal(special.interim[0]['x-file-early'], 'once');
  assert.equal(file.interim.length, 0);
  assert.equal(file.body, 'hello file\n');
  assert.equal(head.headers[':status'], 200);
  assert.equal(head.headers['content-length'], '11');
  assert.equal(head.body, '');
  assert.equal(range.headers[':status'], 206);
  assert.equal(range.headers['content-range'], 'bytes 0-3/11');
  assert.equal(range.body, 'hell');
  assert.ok(file.headers.etag);
  const cached = await request('/asset.txt', 'GET', { 'if-none-match': file.headers.etag });
  assert.equal(cached.headers[':status'], 304);
  assert.equal(cached.body, '');
  const listing = await request('/');
  assert.equal(listing.headers[':status'], 200);
  assert.ok(listing.body.includes('asset.txt'));
  const redirect = await request('/sub');
  assert.equal(redirect.headers[':status'], 302);
  assert.equal(redirect.headers.location, '/sub/');
} finally {
  client.destroy();
}
