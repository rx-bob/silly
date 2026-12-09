import assert from 'node:assert/strict';
import http2 from 'node:http2';

const [port, mode, missingDate] = process.argv.slice(2);
const session = http2.connect(`http://127.0.0.1:${port}`);
session.setTimeout(8000, () => session.destroy(new Error('proxy identity deadline')));

function collect(path, connection = session) {
  return new Promise((resolve, reject) => {
    const request = connection.request({ ':path': path });
    const chunks = [];
    request.on('response', headers => { request.responseHeaders = headers; });
    request.on('data', chunk => chunks.push(chunk));
    request.on('error', reject);
    request.on('end', () => resolve({
      headers: request.responseHeaders,
      body: Buffer.concat(chunks).toString(),
    }));
    request.end();
  });
}

function expected(path) {
  let server = [];
  if (mode === 'on') server = ['proxy-test'];
  if (mode === 'preserve' && ['/identity/server', '/identity/both', '/identity/duplicates'].includes(path)) {
    server = ['upstream-one'];
  }
  let date = [];
  if (['/identity/date', '/identity/both', '/identity/duplicates'].includes(path)) {
    date = ['Thu, 01 Jan 1970 00:00:00 GMT'];
  } else if (missingDate === 'on') {
    date = 'generated';
  }
  if (path === '/identity/nominated') {
    date = missingDate === 'on' ? 'generated' : [];
    server = mode === 'on' ? ['proxy-test'] : [];
  }
  return { server, date };
}

function dateValues(headers) {
  if (headers.date === undefined) return [];
  return Array.isArray(headers.date) ? headers.date : [headers.date];
}

function serverValues(headers) {
  if (headers.server === undefined) return [];
  return Array.isArray(headers.server) ? headers.server : [headers.server];
}

function check(path, result, status, body) {
  assert.equal(result.headers[':status'], status, path);
  assert.equal(result.body, body, path);
  const { server, date } = expected(path);
  assert.deepEqual(serverValues(result.headers), server, `${path} Server`);
  const dates = dateValues(result.headers);
  if (date === 'generated') {
    assert.equal(dates.length, 1, `${path} Date`);
    const parsed = Date.parse(dates[0]);
    assert(Number.isFinite(parsed));
    assert(Math.abs(Date.now() - parsed) < 10000, `${path} generated stale Date ${dates[0]}`);
  } else {
    assert.deepEqual(dates, date, `${path} Date`);
  }
  assert.equal(result.headers['x-repeated'], 'first, second', `${path} duplicate unrelated fields`);
}

try {
  for (const variant of ['none', 'server', 'date', 'both', 'duplicates', 'nominated']) {
    const path = `/identity/${variant}`;
    check(path, await collect(path), 404, 'identity-origin');
  }
  const local = await collect('/mapped');
  assert.equal(local.headers[':status'], 599);
  assert.equal(local.body, 'mapped failure');
  assert.equal(dateValues(local.headers).length, 1, 'local proxy error must get Date');
  assert.deepEqual(serverValues(local.headers), mode === 'on' ? ['proxy-test'] : []);
} finally {
  session.destroy();
}

if (mode === 'on' && missingDate === 'on') {
  const bounded = http2.connect(`http://127.0.0.1:${port}`, { settings: { maxHeaderListSize: 64 } });
  bounded.setTimeout(8000, () => bounded.destroy(new Error('bounded proxy identity deadline')));
  try {
    const failure = await collect('/identity/both', bounded);
    assert.equal(failure.headers[':status'], 500);
    assert.deepEqual(Object.keys(failure.headers), [':status']);
    assert.equal(failure.body, '');
  } finally {
    bounded.destroy();
  }
}

console.log(`HTTP/2 proxy identity mode=${mode} missing-date=${missingDate} passed`);
