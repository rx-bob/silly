import assert from 'node:assert/strict';
import { once } from 'node:events';
import net from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';

const LOG_BYTES_MAX = 2 * 1024 * 1024;

export async function stopChild(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const finished = once(child, 'exit');
  const deadline = setTimeout(() => child.kill('SIGKILL'), 2000);
  try {
    child.kill();
    await finished;
  } finally {
    clearTimeout(deadline);
  }
}

export function captureLogs(child, forward = false) {
  const chunks = [];
  let bytes = 0;
  let overflow = false;
  child.stderr.on('data', chunk => {
    if (overflow) return;
    if (chunk.length > LOG_BYTES_MAX - bytes) {
      overflow = true;
      child.kill();
      return;
    }
    bytes += chunk.length;
    chunks.push(chunk);
    if (forward) process.stderr.write(chunk);
  });
  return () => {
    assert(!overflow, 'fixture log capture limit exceeded');
    return Buffer.concat(chunks, bytes).toString();
  };
}

export async function reservePort() {
  const listener = net.createServer();
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const { port } = listener.address();
  listener.close();
  await once(listener, 'close');
  return port;
}

export async function awaitListener(port, child) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    assert.equal(child.exitCode, null, 'server exited before becoming ready');
    assert.equal(child.signalCode, null, 'server stopped before becoming ready');
    const ready = await new Promise(resolve => {
      const socket = net.connect(port, '127.0.0.1');
      socket.once('connect', () => {
        socket.destroy();
        resolve(true);
      });
      socket.once('error', () => resolve(false));
      socket.setTimeout(100, () => {
        socket.destroy();
        resolve(false);
      });
    });
    if (ready) {
      await delay(100);
      return;
    }
    await delay(20);
  }
  throw new Error('server startup deadline exceeded');
}

export function captureBody(stream, parts, reject, limit = 65536) {
  let bytes = 0;
  stream.on('data', chunk => {
    if (chunk.length > limit - bytes) {
      reject(new Error('fixture body capture limit exceeded'));
      stream.destroy();
      return;
    }
    bytes += chunk.length;
    parts.push(chunk);
  });
}

export async function readBounded(socket, limit = 65536) {
  socket.setTimeout(5000, () => socket.destroy(new Error('fixture socket deadline exceeded')));
  const parts = [];
  let bytes = 0;
  for await (const part of socket) {
    bytes += part.length;
    assert(bytes <= limit, 'fixture socket capture limit exceeded');
    parts.push(part);
  }
  return Buffer.concat(parts).toString();
}
