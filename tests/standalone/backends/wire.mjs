import assert from 'node:assert/strict';
import http2 from 'node:http2';
import { readFileSync } from 'node:fs';

const [port, ca] = process.argv.slice(2);
const session = http2.connect((ca ? 'https' : 'http') + '://127.0.0.1:' + port,
  ca ? { servername: 'localhost', ca: readFileSync(ca) } : {});
session.setTimeout(8000, () => session.destroy(new Error('backend wire timeout')));
try {
  const result = await new Promise((resolve, reject) => {
    const req = session.request({ ':authority': 'a.test', ':path': '/mixed/hints' });
    const chunks = [];
    let final, trailers, hint;
    req.on('error', reject);
    req.on('headers', head => { if (head[':status'] === 103) hint = head.link; });
    req.on('response', head => { final = head; });
    req.on('trailers', fields => { trailers = fields; });
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => resolve({ final, trailers, hint, result: JSON.parse(Buffer.concat(chunks)) }));
    req.end();
  });
  if (ca) assert.equal(session.alpnProtocol, 'h2');
  assert.equal(result.final[':status'], 200);
  assert.equal(result.final['x-route'], 'api');
  assert.match(result.result.path, /\/hints$/);
  assert.equal(result.hint, '</asset>');
  assert.equal(result.trailers['x-end'], 'done');
  let goaway = false;
  session.on('goaway', () => { goaway = true; });
  async function request(path) {
    return new Promise((resolve, reject) => {
      const stream = session.request({ ':authority': 'a.test', ':path': path });
      let head;
      const chunks = [];
      stream.on('error', reject);
      stream.on('response', value => { head = value; });
      stream.on('data', chunk => chunks.push(chunk));
      stream.on('end', () => resolve({ head, body: JSON.parse(Buffer.concat(chunks)) }));
      stream.end();
    });
  }
  const [closeOn, closeOff] = await Promise.all([request('/close-on'), request('/close-off')]);
  for (const response of [closeOn, closeOff]) {
    assert.equal(response.head[':status'], 200);
    assert.equal(response.head.connection, undefined);
    assert.match(response.body.path, /\/close$/);
  }
  assert.equal((await request('/api/after-close')).head[':status'], 200);
  assert.equal(goaway, false);
} finally {
  session.close();
}
