import assert from 'node:assert/strict';
import http2 from 'node:http2';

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
} finally {
  session.destroy();
}
console.log('HTTP/1 upstream to HTTP/2 downstream trailers passed');
