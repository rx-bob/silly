import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import http2 from 'node:http2';
import { awaitListener, captureLogs, reservePort, stopChild } from './support.mjs';

const [binary] = process.argv.slice(2);
const port = await reservePort();
const child = spawn(binary,['http2',String(port)],{
  env: { ...process.env, SILLY_TEST_SERVER_TIMING:'1', SILLY_TEST_TIMING_HOST:'1', SILLY_H2_TEST_LIMITS:'1' },
  stdio: ['ignore','ignore','pipe'],
});
const logs = captureLogs(child);

function h1(method,path,host,body = '') {
  return new Promise((resolve,reject) => {
    const req = http.request({host:'127.0.0.1',port,method,path,headers:{Host:host,Origin:'https://client.test',
      ...(body ? {'Content-Length':Buffer.byteLength(body)} : {})}},res => {
      res.resume();
      res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,trailers:res.trailers}));
      res.on('error',reject);
    });
    req.setTimeout(5000,()=>req.destroy(new Error('timing policy deadline')));
    req.on('error',reject);
    req.end(body);
  });
}

try {
  await awaitListener(port,child);
  for (const [method,path,body,status] of [['GET','/ok','',200],['GET','/missing','',404],
    ['POST','/ok','',405],['POST','/tiny','xx',413]]) {
    const result = await h1(method,path,'timed.silly.test',body);
    assert.equal(result.status,status);
    assert.match(result.headers['server-timing'], /request-header;dur=\d+/);
    assert.equal(result.headers['transfer-encoding'],'chunked');
    assert.match(result.trailers['server-timing'], /response;dur=\d+/);
    assert.equal(result.headers['access-control-allow-origin'],'https://client.test');
  }
  for (const path of ['/quiet','/quiet/missing']) {
    const result = await h1('GET',path,'timed.silly.test');
    assert.equal(result.headers['server-timing'],undefined);
    assert.equal(result.trailers['server-timing'],undefined);
  }
  const globalOnly = await h1('GET','/ok','unknown.silly.test');
  assert.equal(globalOnly.status,421);
  assert.match(globalOnly.headers['server-timing'],/request-header;dur=\d+/);
  assert.equal(globalOnly.trailers['server-timing'],undefined);
  const session = http2.connect('http://127.0.0.1:' + port);
  session.setTimeout(5000, () => session.destroy(new Error('timing policy deadline')));
  try {
    for (const [authority,path,status,enabled] of [
      ['timed.silly.test','/ok',200,true],['timed.silly.test','/quiet/missing',404,false],
      ['timed.silly.test','/quietly',404,true],['unknown.silly.test','/ok',421,true],
    ]) {
      const result = await new Promise((resolve,reject) => {
        const req = session.request({':authority':authority,':path':path});
        let headers, trailers;
        req.on('response',v=>{headers=v;});
        req.on('trailers',v=>{trailers=v;});
        req.on('data',()=>{});
        req.on('error',reject);
        req.on('end',()=>resolve({headers,trailers}));
        req.end();
      });
      assert.equal(result.headers[':status'],status);
      assert.equal(Boolean(result.headers['server-timing']),enabled);
      assert.equal(Boolean(result.trailers?.['server-timing']),enabled);
    }
  } finally { session.destroy(); }
  console.log('Scoped Server-Timing real H1/H2 host/path, 404/405/413, early global response and CORS policy passed');
} finally { await stopChild(child); logs(); }
