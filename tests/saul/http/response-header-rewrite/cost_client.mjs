import assert from 'node:assert/strict';
import http2 from 'node:http2';

const [port, path, expected] = process.argv.slice(2);
const client = http2.connect(`http://127.0.0.1:${port}`);
client.setTimeout(5000, () => client.destroy(new Error('cost fixture timeout')));
try {
  for (let index = 0; index < 64; index += 1) {
    await new Promise((resolve, reject) => {
      const request = client.request({ ':path': path });
      let body = '';
      request.on('headers', () => reject(new Error('unexpected informational block')));
      request.on('response', headers => {
        assert.equal(headers[':status'], 200);
        assert.equal(headers['x-app'], 'ordinary');
        assert.equal(headers['x-rewrite'], expected === 'yes' ? 'yes' : undefined);
        assert.equal(headers['x-other'], undefined);
      });
      request.on('data', chunk => { body += chunk; });
      request.on('error', reject);
      request.on('end', () => { assert.equal(body, 'ok'); resolve(); });
      request.end();
    });
  }
} finally {
  client.destroy();
}
