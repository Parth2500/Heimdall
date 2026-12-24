import assert from 'node:assert/strict';
import { test } from 'node:test';
import worker from './worker.js';

async function forward(url, init) {
  let sent;
  const env = { HEIMDALL: { fetch: async (request) => ((sent = request), new Response(null, { status: 302, headers: { Location: '/next' } })) } };
  const response = await worker.fetch(new Request(url, init), env);
  return { sent, response };
}

test('replaces forwarded headers from the client', async () => {
  const { sent } = await forward('https://login.example.workers.dev/oauth/v1/authorize?a=1', {
    headers: { 'CF-Connecting-IP': '203.0.113.9', 'X-Forwarded-For': '6.6.6.6', 'X-Forwarded-Proto': 'http', 'X-Forwarded-Host': 'evil.example' },
  });
  assert.equal(sent.headers.get('X-Forwarded-For'), '203.0.113.9');
  assert.equal(sent.headers.get('X-Forwarded-Proto'), 'https');
  assert.equal(sent.headers.get('X-Forwarded-Host'), null);
  assert.equal(sent.url, 'http://login.example.workers.dev/oauth/v1/authorize?a=1');
});

test('a plain HTTP request stays marked as plain HTTP, so Heimdall refuses it', async () => {
  const { sent } = await forward('http://login.example.workers.dev/');
  assert.equal(sent.headers.get('X-Forwarded-Proto'), 'http');
});

test('passes the method, the body, and a redirect unchanged', async () => {
  const { sent, response } = await forward('https://login.example.workers.dev/oauth/v1/token', { method: 'POST', body: 'grant_type=x' });
  assert.equal(sent.method, 'POST');
  assert.equal(await sent.text(), 'grant_type=x');
  assert.equal(sent.redirect, 'manual');
  assert.equal(response.status, 302);
});

test('answers 503 when the tunnel is down', async () => {
  const response = await worker.fetch(new Request('https://login.example.workers.dev/'), { HEIMDALL: { fetch: async () => { throw new Error('down'); } } });
  assert.equal(response.status, 503);
});
