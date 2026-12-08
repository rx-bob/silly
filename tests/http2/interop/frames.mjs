import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';
import { EventEmitter, once } from 'node:events';

const FRAME_CAPTURE_BYTES_MAX = 16 * 1024 * 1024;
const FRAME_CAPTURE_COUNT_MAX = 1024;

function u32(value) {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value);
  return bytes;
}

function setting(identifier, value) {
  const bytes = Buffer.alloc(6);
  bytes.writeUInt16BE(identifier);
  bytes.writeUInt32BE(value, 2);
  return bytes;
}

function frame(type, flags, stream, payload = Buffer.alloc(0)) {
  const header = Buffer.alloc(9);
  header.writeUIntBE(payload.length, 0, 3);
  header[3] = type;
  header[4] = flags;
  header.writeUInt32BE(stream, 5);
  return Buffer.concat([header, payload]);
}

function text(value) {
  const bytes = Buffer.from(value);
  assert(bytes.length < 127);
  return Buffer.concat([Buffer.from([bytes.length]), bytes]);
}

function literal(name, value, indexed = false) {
  return Buffer.concat([Buffer.from([indexed ? 0x40 : 0]), text(name), text(value)]);
}

function request(port, path, post = false, extra = Buffer.alloc(0), secure = false) {
  return Buffer.concat([
    Buffer.from([post ? 0x83 : 0x82, secure ? 0x87 : 0x86, 0x04]), text(path),
    Buffer.from([0x01]), text(`127.0.0.1:${port}`),
    post ? literal('content-type', 'application/json') : Buffer.alloc(0), extra,
  ]);
}

class Peer {
  constructor(socket, expectSwitch = false) {
    this.socket = socket;
    this.events = new EventEmitter();
    this.pending = Buffer.alloc(0);
    this.received = [];
    this.receivedBytes = 0;
    this.failure = null;
    this.switchReply = expectSwitch ? null : "";
    socket.on('data', bytes => {
      if (bytes.length > FRAME_CAPTURE_BYTES_MAX - this.pending.length - this.receivedBytes) {
        socket.destroy(new Error('fixture frame byte limit exceeded'));
        return;
      }
      this.pending = Buffer.concat([this.pending, bytes]);
      if (this.switchReply === null) {
        const end = this.pending.indexOf("\r\n\r\n");
        if (end === -1) return;
        this.switchReply = this.pending.subarray(0, end + 4).toString();
        this.pending = this.pending.subarray(end + 4);
        this.events.emit('switch');
      }
      while (this.pending.length >= 9) {
        const length = this.pending.readUIntBE(0, 3);
        if (this.pending.length < length + 9) break;
        if (this.received.length >= FRAME_CAPTURE_COUNT_MAX) {
          socket.destroy(new Error('fixture frame count limit exceeded'));
          return;
        }
        this.receivedBytes += length + 9;
        this.received.push({
          type: this.pending[3], flags: this.pending[4],
          stream: this.pending.readUInt32BE(5) & 0x7fffffff,
          payload: this.pending.subarray(9, 9 + length),
        });
        this.pending = this.pending.subarray(9 + length);
      }
      this.events.emit('frame');
    });
    socket.on('error', error => this.fail(error));
    socket.on('close', () => this.fail(new Error('peer disconnected')));
  }

  fail(error) {
    if (this.failure !== null) return;
    this.failure = error;
    this.events.emit('failure', error);
  }

  send(type, flags, stream, payload) {
    this.socket.write(frame(type, flags, stream, payload));
  }

  async next() {
    while (this.received.length === 0) {
      if (this.failure !== null) throw this.failure;
      await new Promise((resolve, reject) => {
        const cleanup = () => {
          clearTimeout(deadline);
          this.events.off('frame', onFrame);
          this.events.off('failure', onFailure);
        };
        const onFrame = () => { cleanup(); resolve(); };
        const onFailure = error => { cleanup(); reject(error); };
        const deadline = setTimeout(() => onFailure(new Error('frame deadline')), 5000);
        this.events.once('frame', onFrame);
        this.events.once('failure', onFailure);
      });
    }
    const item = this.received.shift();
    this.receivedBytes -= item.payload.length + 9;
    return item;
  }

  async until(predicate, observe = () => {}) {
    for (let turn = 0; turn < 1024; turn += 1) {
      const incoming = await this.next();
      observe(incoming);
      if (predicate(incoming)) return incoming;
    }
    throw new Error('frame iteration limit');
  }

  async ping(observe = () => {}) {
    const payload = Buffer.from('credit01');
    this.send(6, 0, 0, payload);
    const ack = await this.until(item => item.type === 6 && (item.flags & 1) !== 0, observe);
    assert.deepEqual(ack.payload, payload);
  }

  headers(id, encoded, end = true, split = 0) {
    if (split === 0) {
      this.send(1, end ? 5 : 4, id, encoded);
    } else {
      this.send(1, end ? 1 : 0, id, encoded.subarray(0, split));
      this.send(9, 4, id, encoded.subarray(split));
    }
  }

  async body(id) {
    const parts = [];
    let bytes = 0;
    await this.until(item => item.stream === id && (item.type === 0 || item.type === 1) && (item.flags & 1) !== 0,
      item => {
        if (item.type === 0 && item.stream === id) {
          bytes += item.payload.length;
          assert(bytes <= FRAME_CAPTURE_BYTES_MAX, 'fixture body capture limit exceeded');
          parts.push(item.payload);
        }
      });
    return Buffer.concat(parts);
  }
}

async function connect(port, streamWindow = 65535, secure = false) {
  const socket = secure ? tls.connect({ host: '127.0.0.1', port, servername: 'localhost',
    rejectUnauthorized: false, ALPNProtocols: ['h2'] }) : net.connect(port, '127.0.0.1');
  await once(socket, secure ? 'secureConnect' : 'connect');
  if (secure) assert.equal(socket.alpnProtocol, 'h2');
  const peer = new Peer(socket);
  socket.write(Buffer.concat([
    Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'),
    frame(4, 0, 0, setting(4, streamWindow)),
  ]));
  const offered = await peer.until(item => item.type === 4 && (item.flags & 1) === 0);
  assert(offered.payload.length >= 6);
  peer.initialSettings = offered.payload;
  peer.initialFrames = [];
  peer.send(4, 1, 0);
  await peer.until(item => item.type === 4 && (item.flags & 1) !== 0, item => peer.initialFrames.push(item));
  return peer;
}

export async function continuationAndRefusal(port) {
  const peer = await connect(port);
  try {
    peer.headers(1, request(port, '/api/workspaces', true), false);
    peer.headers(3, request(port, '/api/workspaces', true), false);
    const refused = request(port, '/healthz', false, literal('custom-key', 'custom-value', true));
    peer.headers(5, refused, true, 5);
    const reset = await peer.until(item => item.type === 3 && item.stream === 5);
    assert.equal(reset.payload.readUInt32BE(), 7);

    peer.send(0, 1, 1, Buffer.from('{"name":"first"}'));
    assert.equal(JSON.parse(await peer.body(1)).name, 'first');
    const indexed = request(port, '/healthz', false, Buffer.from([0xbe]));
    peer.headers(7, indexed, true, 1);
    assert.equal((await peer.body(7)).toString(), 'ok');
    peer.send(0, 1, 3, Buffer.from('{"name":"second"}'));
    assert.equal(JSON.parse(await peer.body(3)).name, 'second');
    const block = request(port, '/healthz');
    peer.headers(9, block, true, block.length - 1);
    assert.equal((await peer.body(9)).toString(), 'ok');
    peer.headers(11, block, true, Math.floor(block.length / 2));
    assert.equal((await peer.body(11)).toString(), 'ok');
    await peer.ping();
    console.log('continuation offsets, capacity refusal and cross-block HPACK context passed');
  } finally {
    peer.socket.destroy();
  }
}

export async function aggregateCredit(port) {
  const peer = await connect(port, 131072);
  try {
    peer.headers(1, request(port, '/large'));
    let received = 0;
    const observe = item => {
      if (item.type === 0 && item.stream === 1) received += item.payload.length;
    };
    await peer.until(() => received >= 65535, observe);
    assert.equal(received, 65535);
    await peer.ping(observe);
    assert.equal(received, 65535);

    peer.send(4, 0, 0, setting(4, 1024));
    await peer.until(item => item.type === 4 && (item.flags & 1) !== 0, observe);
    peer.send(8, 0, 0, u32(65537));
    peer.send(8, 0, 1, u32(64511));
    await peer.ping(observe);
    assert.equal(received, 65535);
    peer.send(8, 0, 1, u32(65537));
    await peer.until(item => item.type === 0 && item.stream === 1 && (item.flags & 1) !== 0, observe);
    assert.equal(received, 131072);
    console.log('aggregate credit 65535 exhausted; negative stream credit recovered; exact 131072 delivered');
  } finally {
    peer.socket.destroy();
  }
}

export async function tlsPressure(port) {
  const size = 8 * 1024 * 1024;
  const peer = await connect(port, size, true);
  try {
    peer.send(8, 0, 0, u32(size - 65535));
    peer.headers(1, request(port, '/pressure', false, Buffer.alloc(0), true));
    peer.socket.pause();
    await delay(350);
    peer.socket.resume();
    let received = 0;
    await peer.until(item => item.type === 0 && item.stream === 1 && (item.flags & 1) !== 0,
      item => {
        if (item.type === 0 && item.stream === 1) received += item.payload.length;
      });
    assert.equal(received, size);
    console.log('TLS write pressure: exact 8 MiB delivered after peer resumed reading');
  } finally {
    peer.socket.destroy();
  }
}

export async function configuredCredit(port) {
  const peer = await connect(port, 4);
  try {
    const settings = new Map();
    for (let offset = 0; offset < peer.initialSettings.length; offset += 6) {
      settings.set(peer.initialSettings.readUInt16BE(offset), peer.initialSettings.readUInt32BE(offset + 2));
    }
    assert.equal(settings.get(3), 4);
    assert.equal(settings.get(4), 65535);
    let connectionGrant = 0;
    let streamGrant = 0;
    const grants = item => {
      if (item.type !== 8) return;
      const increment = item.payload.readUInt32BE(0) & 0x7fffffff;
      if (item.stream === 0) connectionGrant += increment;
      if (item.stream === 1) streamGrant += increment;
    };
    peer.initialFrames.forEach(grants);
    peer.headers(1, request(port, '/echo', true), false);
    await peer.until(() => connectionGrant >= 65537 && streamGrant >= 65537, grants);
    assert.equal(connectionGrant, 65537);
    assert.equal(streamGrant, 65537);

    peer.send(0, 0, 1, Buffer.from('abcdef'));
    const received = [];
    await peer.until(item => item.type === 0 && item.stream === 1, item => {
      if (item.type === 0 && item.stream === 1) received.push(item.payload);
    });
    assert.equal(Buffer.concat(received).toString(), 'abcd');
    peer.headers(3, request(port, '/healthz'));
    assert.equal((await peer.body(3)).toString(), 'ok');
    peer.send(0, 1, 1, Buffer.from('gh'));
    peer.send(8, 0, 1, u32(16));
    await peer.until(item => item.stream === 1 && item.type === 0 && (item.flags & 1) !== 0,
      item => { if (item.type === 0 && item.stream === 1) received.push(item.payload); });
    assert.equal(Buffer.concat(received).toString(), 'abcdefgh');
    console.log('Configured large receive credit and independent response-window restoration passed');
  } finally { peer.socket.destroy(); }
}

export async function configuredExecutorSerial(port) {
  const peer = await connect(port, 0);
  try {
    peer.headers(1, request(port, '/api/workspaces', true), false);
    peer.send(0, 1, 1, Buffer.from('{"name":"first executor"}'));
    await peer.until(item => item.type === 1 && item.stream === 1);
    peer.headers(3, request(port, '/api/workspaces', true), false);
    peer.send(0, 1, 3, Buffer.from('{"name":"second executor"}'));
    const seen = [];
    await peer.ping(item => seen.push(item));
    assert(!seen.some(item => item.type === 1 && item.stream === 3));
    peer.send(8, 0, 1, u32(1024));
    assert.equal(JSON.parse(await peer.body(1)).name, 'first executor');
    await peer.until(item => item.type === 1 && item.stream === 3);
    peer.send(8, 0, 3, u32(1024));
    assert.equal(JSON.parse(await peer.body(3)).name, 'second executor');
    console.log('Configured single running permit retained through executor response transfer');
  } finally { peer.socket.destroy(); }
}

export async function configuredInputPause(port) {
  const peer = await connect(port);
  try {
    peer.headers(1, request(port, '/echo', true), false);
    peer.send(0, 0, 1, Buffer.from('first'));
    peer.headers(3, request(port, '/echo', true), false);
    const body = Buffer.alloc(32768, 'z');
    peer.send(0, 0, 3, body.subarray(0, 16384));
    peer.send(0, 0, 3, body.subarray(16384));
    const early = [];
    await peer.ping(item => early.push(item));
    assert(!early.some(item => item.type === 8 && item.stream === 3));
    const first = early.filter(item => item.type === 0 && item.stream === 1).map(item => item.payload);
    peer.headers(5, request(port, '/healthz'));
    await peer.until(item => item.type === 0 && item.stream === 5 && (item.flags & 1) !== 0,
      item => { if (item.type === 0 && item.stream === 1) first.push(item.payload); });
    peer.send(0, 1, 1, Buffer.from(' done'));
    const second = [];
    let restored = 0;
    const observe = item => {
      if (item.type === 0 && item.stream === 1) first.push(item.payload);
      if (item.type === 0 && item.stream === 3) second.push(item.payload);
      if (item.type === 8 && item.stream === 3) restored += item.payload.readUInt32BE(0) & 0x7fffffff;
    };
    await peer.until(item => item.type === 0 && item.stream === 1 && (item.flags & 1) !== 0, observe);
    assert.equal(Buffer.concat(first).toString(), 'first done');
    if (restored === 0) await peer.until(() => restored > 0, observe);
    assert(restored > 0);
    peer.send(0, 1, 3, Buffer.from('tail'));
    await peer.until(item => item.type === 0 && item.stream === 3 && (item.flags & 1) !== 0, observe);
    assert.deepEqual(Buffer.concat(second), Buffer.concat([body, Buffer.from('tail')]));
    console.log('Pending upload held request credit while a regular sibling completed; refill resumed upload');
  } finally { peer.socket.destroy(); }
}

async function eventDeadline(emitter, name, milliseconds = 5000) {
  let timer;
  return await Promise.race([
    once(emitter, name),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${name} fixture deadline`)), milliseconds);
    }),
  ]).finally(() => clearTimeout(timer));
}

async function readHttp1Health(socket) {
  let bytes = Buffer.alloc(0);
  return await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => finish(new Error('HTTP/1 fixture deadline')), 3000);
    const finish = error => {
      clearTimeout(timeout);
      socket.off('data', read);
      socket.off('error', finish);
      if (error) reject(error);
      else resolve(bytes.toString());
    };
    const read = chunk => {
      bytes = Buffer.concat([bytes, chunk]);
      if (bytes.length > 4096) return finish(new Error('HTTP/1 fixture size'));
      const end = bytes.indexOf('\r\n\r\n');
      if (end >= 0 && bytes.length >= end + 6) finish();
    };
    socket.on('data', read);
    socket.once('error', finish);
  });
}

export async function legacyUpgrade(port, later = false, empty = false, interrupted = false) {
  const socket = net.connect(port, '127.0.0.1');
  await once(socket, 'connect');
  try {
    if (later) {
      const first = readHttp1Health(socket);
      socket.write('GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n');
      assert.match(await first, /^HTTP\/1\.1 200[\s\S]*\r\n\r\nok$/);
    }
    const peer = new Peer(socket, true);
    const settings = empty ? '' : setting(4, 32768).toString('base64url');
    const preface = Buffer.concat([Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'), frame(4, 0, 0)]);
    const head = Buffer.from('GET /healthz HTTP/1.1\r\nHost: localhost\r\n' +
      'Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: ' + settings + '\r\n\r\n');
    if (later || interrupted) {
      socket.write(head);
      if (peer.switchReply === null) await eventDeadline(peer.events, 'switch');
      assert.match(peer.switchReply, /^HTTP\/1\.1 101 /);
      if (interrupted) return;
      socket.write(preface.subarray(0, 7));
      socket.write(preface.subarray(7));
    } else {
      socket.write(Buffer.concat([head, preface]));
    }
    const first = await peer.next();
    assert.match(peer.switchReply, /^HTTP\/1\.1 101 /);
    assert.equal(first.type, 4);
    assert.equal(first.flags, 0);
    peer.send(4, 1, 0);
    assert.equal((await peer.body(1)).toString(), 'ok');
    peer.headers(3, request(port, '/healthz'));
    assert.equal((await peer.body(3)).toString(), 'ok');
  } finally {
    socket.destroy();
  }
}

export async function gracefulDrain(port, signal, positive, secure = false) {
  const peer = await connect(port, 65535, secure);
  try {
    peer.headers(1, request(port, '/api/workspaces', true), false);
    peer.headers(3, request(port, '/api/workspaces', true), false);
    await peer.ping();
    signal();
    const first = await peer.until(item => item.type === 7);
    assert.equal(first.payload.readUInt32BE(), 0x7fffffff);
    assert.equal(first.payload.readUInt32BE(4), 0);
    peer.send(3, 0, 1, u32(8));
    peer.send(0, 1, 3, Buffer.from('{"name":"sibling"}'));
    assert.equal(JSON.parse(await peer.body(3)).name, 'sibling');
    const final = await peer.until(item => item.type === 7);
    assert.equal(final.payload.readUInt32BE(), 3);
    assert.equal(final.payload.readUInt32BE(4), 0);
    if (positive) {
      if (!peer.socket.destroyed) await eventDeadline(peer.socket, 'close');
    }
  } finally {
    peer.socket.destroy();
  }
}

async function hintHeaders(peer, stream, statuses) {
  for (const status of statuses) {
    const head = await peer.until(item => item.type === 1 && item.stream === stream);
    assert.equal(head.flags & 4, 4);
    if (status < 200) {
      assert.equal(head.flags & 1, 0);
      assert.deepEqual(head.payload.subarray(0, 6), Buffer.concat([Buffer.from([0x20, 0x08, 3]), Buffer.from(String(status))]));
      if (status === 103) {
        assert(head.payload.includes(Buffer.from('</a.css>')));
        assert(head.payload.includes(Buffer.from('</b.js>')));
      }
    } else {
      assert.deepEqual(head.payload.subarray(0, 2), Buffer.from([0x20, 0x88]));
    }
  }
}

export async function hintUpgrade(port) {
  const socket = net.connect(port, '127.0.0.1');
  await once(socket, 'connect');
  try {
    const peer = new Peer(socket, true);
    const settings = setting(4, 32768).toString('base64url');
    socket.write(Buffer.concat([
      Buffer.from('GET /hint HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: ' + settings + '\r\n\r\n'),
      Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'), frame(4, 0, 0),
    ]));
    await peer.until(item => item.type === 4 && item.flags === 0);
    assert.match(peer.switchReply, /^HTTP\/1\.1 101 /);
    peer.send(4, 1, 0);
    await hintHeaders(peer, 1, [103, 102, 200]);
    assert.equal((await peer.body(1)).toString(), 'hint-final');
  } finally { socket.destroy(); }
}

export async function hintZeroCredit(port, secure) {
  const peer = await connect(port, 0, secure);
  try {
    peer.headers(1, request(port, '/hint', false, Buffer.alloc(0), secure));
    await hintHeaders(peer, 1, [103, 102, 200]);
    await peer.ping(item => assert.notEqual(item.type, 0));
    const headRequest = request(port, '/hint', false, Buffer.alloc(0), secure);
    const methodHead = Buffer.concat([literal(':method', 'HEAD'), headRequest.subarray(1)]);
    peer.headers(3, methodHead);
    await hintHeaders(peer, 3, [103, 102, 200]);
    peer.send(8, 0, 1, u32(10));
    assert.equal((await peer.body(1)).toString(), 'hint-final');
  } finally { peer.socket.destroy(); }
}

export async function hintFragmented(port, secure) {
  const peer = await connect(port, 0, secure);
  try {
    peer.headers(1, request(port, '/hint-large', false, Buffer.alloc(0), secure));
    const first = await peer.until(item => item.type === 1 && item.stream === 1);
    assert.equal(first.payload.length, 16384);
    assert.equal(first.flags, 0);
    const second = await peer.next();
    assert.equal(second.type, 9);
    assert.equal(second.stream, 1);
    assert.equal(second.flags, 4);
    const encoded = Buffer.concat([first.payload, second.payload]);
    assert.deepEqual(encoded.subarray(0, 6), Buffer.concat([Buffer.from([0x20, 0x08, 3]), Buffer.from('103')]));
    assert(encoded.includes(Buffer.alloc(8178, 'a')));
    assert(encoded.includes(Buffer.alloc(8178, 'b')));
    await hintHeaders(peer, 1, [200]);
    await peer.ping(item => assert.notEqual(item.type, 0));
    peer.send(8, 0, 1, u32(10));
    assert.equal((await peer.body(1)).toString(), 'hint-final');
  } finally { peer.socket.destroy(); }
}

export async function timingCredit(port) {
  const peer = await connect(port, 0);
  try {
    peer.headers(1, request(port, '/healthz'));
    const head = await peer.until(item => item.stream === 1 && item.type === 1);
    assert.equal(head.flags & 1, 0);
    assert(head.payload.includes(Buffer.from('server-timing')));
    // An empty body is not DATA-window limited.
    peer.headers(3, request(port, '/timing-enforce/empty'));
    const empty = [];
    await peer.until(item => item.stream === 3 && item.type === 1 && (item.flags & 1) !== 0,
      item => empty.push(item));
    assert(empty.some(item => item.stream === 3 && item.payload.includes(Buffer.from('response;dur='))));
    assert(!empty.some(item => item.stream === 1 && (item.type === 0 || item.type === 1)));
    // While stream 1 still has zero credit its body and terminal block must not advance.
    await delay(150);
    const held = [];
    await peer.ping(item => held.push(item));
    assert(!held.some(item => item.stream === 1 && (item.type === 0 || item.type === 1)));
    peer.send(8, 0, 1, u32(2));
    const body = [];
    const terminal = await peer.until(item => item.stream === 1 && item.type === 1 && (item.flags & 1) !== 0,
      item => { if (item.type === 0 && item.stream === 1) body.push(item.payload); });
    assert.equal(Buffer.concat(body).toString(), 'ok');
    const sample = /response;dur=(\d+)/.exec(terminal.payload.toString('ascii'));
    assert(sample && Number(sample[1]) >= 100, 'late response must include the held window duration');
    // Cancel a held request while another finishes, then reuse its capacity.
    peer.headers(5, request(port, '/healthz'));
    await peer.until(item => item.type === 1 && item.stream === 5);
    peer.headers(7, request(port, '/timing-enforce/empty'));
    peer.send(3, 0, 5, u32(8));
    assert.equal((await peer.body(7)).length, 0);
    peer.headers(9, request(port, '/healthz'));
    peer.send(8, 0, 9, u32(2));
    assert.equal((await peer.body(9)).toString(), 'ok');
    console.log('Server-Timing actual zero DATA credit, delayed terminal duration, empty completion and cancellation/reuse passed');
  } finally { peer.socket.destroy(); }
}

export async function timingFragmented(port) {
  const peer = await connect(port);
  try {
    const block = frame(1,5,1,request(port,'/healthz'));
    peer.socket.write(block.subarray(0,5));
    await delay(150);
    peer.socket.write(block.subarray(5));
    const head = await peer.until(item => item.type === 1 && item.stream === 1);
    const duration = /request-header;dur=(\d+)/.exec(head.payload.toString('ascii'));
    assert(duration && Number(duration[1]) >= 100, 'initial frame ingress must survive a split TCP read');
    assert.equal((await peer.body(1)).toString(),'ok');
    console.log('Server-Timing initial HEADERS frame timestamp retained across partial reads');
  } finally { peer.socket.destroy(); }
}

export async function timingUpgrade(port) {
  const socket = net.connect(port,'127.0.0.1');
  await once(socket,'connect');
  try {
    const peer = new Peer(socket,true);
    const settings = setting(4,32768).toString('base64url');
    socket.write('GET /healthz HTTP/1.1\r\nHost: localhost\r\n');
    await delay(150);
    socket.write(Buffer.concat([
      Buffer.from('Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: ' + settings + '\r\n\r\n'),
      Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'),frame(4,0,0),
    ]));
    await peer.until(item => item.type === 4 && item.flags === 0);
    assert.match(peer.switchReply,/^HTTP\/1\.1 101 /);
    peer.send(4,1,0);
    const head = await peer.until(item => item.type === 1 && item.stream === 1);
    const duration = /request-header;dur=(\d+)/.exec(head.payload.toString('ascii'));
    assert(duration && Number(duration[1]) >= 100, 'h2c stream 1 must inherit the H1 request ingress');
    const parts = [];
    const suffix = await peer.until(item => item.type === 1 && item.stream === 1 && (item.flags & 1) !== 0,
      item => { if (item.type === 0 && item.stream === 1) parts.push(item.payload); });
    assert.equal(Buffer.concat(parts).toString(),'ok');
    assert(suffix.payload.includes(Buffer.from('response;dur=')));
    console.log('Server-Timing h2c stream 1 migration retained both snapshots');
  } finally { socket.destroy(); }
}

export async function timingPeerLimit(port) {
  const peer = await connect(port,0);
  try {
    peer.headers(1,request(port,'/healthz'));
    await peer.until(item => item.stream === 1 && item.type === 1);
    peer.send(4,0,0,setting(6,0));
    await peer.until(item => item.type === 4 && (item.flags & 1) !== 0);
    peer.send(8,0,1,u32(2));
    const chunks = [];
    const ending = await peer.until(item => item.stream === 1 && (item.flags & 1) !== 0
      && (item.type === 0 || item.type === 1), item => {
        if (item.stream === 1 && item.type === 0) chunks.push(item.payload);
      });
    assert.equal(Buffer.concat(chunks).toString(),'ok');
    assert.equal(ending.payload.length,0);
    console.log('Server-Timing optional H2 late field omitted on a reduced peer field budget without stranding stream');
  } finally { peer.socket.destroy(); }
}

export async function timingLargeTrailer(port) {
  const peer = await connect(port);
  try {
    peer.headers(1,request(port,'/timing-fragmented-trailer'));
    const head = await peer.until(item => item.type === 1 && item.stream === 1);
    assert.equal(head.flags & 1,0);
    const body = [];
    const leading = await peer.until(item => item.type === 1 && item.stream === 1 && (item.flags & 1) !== 0,
      item => { if (item.type === 0 && item.stream === 1) body.push(item.payload); });
    assert.equal(Buffer.concat(body).toString(),'ok');
    assert.equal(leading.payload.length,16384);
    assert.equal(leading.flags & 4,0);
    const continuation = await peer.next();
    assert.equal(continuation.stream,1);
    assert.equal(continuation.type,9);
    assert.equal(continuation.flags,4);
    const block = Buffer.concat([leading.payload,continuation.payload]);
    assert(block.includes(Buffer.from('x-large')));
    assert(block.includes(Buffer.alloc(16360,'x')));
    assert(block.includes(Buffer.from('server-timing')));
    assert(block.includes(Buffer.from('response;dur=')));
    await peer.ping();
    console.log('Server-Timing legal 16384-byte trailing HEADERS plus CONTINUATION passed');
  } finally { peer.socket.destroy(); }
}
