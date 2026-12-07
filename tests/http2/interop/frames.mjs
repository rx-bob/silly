import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';
import { EventEmitter, once } from 'node:events';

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
  constructor(socket) {
    this.socket = socket;
    this.events = new EventEmitter();
    this.pending = Buffer.alloc(0);
    this.received = [];
    socket.on('data', bytes => {
      this.pending = Buffer.concat([this.pending, bytes]);
      while (this.pending.length >= 9) {
        const length = this.pending.readUIntBE(0, 3);
        if (this.pending.length < length + 9) break;
        this.received.push({
          type: this.pending[3], flags: this.pending[4],
          stream: this.pending.readUInt32BE(5) & 0x7fffffff,
          payload: this.pending.subarray(9, 9 + length),
        });
        this.pending = this.pending.subarray(9 + length);
      }
      this.events.emit('frame');
    });
    socket.on('error', error => this.events.emit('failure', error));
    socket.on('close', () => this.events.emit('failure', new Error('peer disconnected')));
  }

  send(type, flags, stream, payload) {
    this.socket.write(frame(type, flags, stream, payload));
  }

  async next() {
    while (this.received.length === 0) {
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
    return this.received.shift();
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
    await this.until(item => item.stream === id && (item.type === 0 || item.type === 1) && (item.flags & 1) !== 0,
      item => {
        if (item.type === 0 && item.stream === id) parts.push(item.payload);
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
  peer.send(4, 1, 0);
  await peer.until(item => item.type === 4 && (item.flags & 1) !== 0);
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
