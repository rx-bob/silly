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
} finally {
  session.close();
}
