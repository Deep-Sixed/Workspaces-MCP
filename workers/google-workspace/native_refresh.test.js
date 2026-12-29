'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const nodeTest = require('node:test');
const tls = require('node:tls');

const test = (name, run) => nodeTest(name, { timeout: 8000 }, run);
const CALENDAR = 'https://www.googleapis.com/auth/calendar.readonly';
const SERVICE = 'google-workspace-extension.geminicli.com';
const REFRESH_URL = `https://${SERVICE}/refreshToken`;
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const ADAPTER = '/app/workspace-server/dist/index.js';
const TOKEN_FILE = '/app/gemini-cli-workspace-token.json';
const NATIVE_PATH = require.resolve('./native.js');

function loadFreshNative() {
  delete require.cache[NATIVE_PATH];
  return require('./native.js');
}

async function withIsolatedNative(fetchImpl, run) {
  const origHttpsRequest = https.request;
  const origTlsConnect = tls.connect;
  const origFetch = globalThis.fetch;
  const origReadFile = fs.promises.readFile;
  const origWriteFile = fs.promises.writeFile;
  const origUnlink = fs.promises.unlink;
  const origEnv = { ...process.env };

  const sent = [];
  const failed = [];
  const passthroughCalls = [];
  let activeCall = { id: 1 };

  https.request = function mockOriginalHttpsRequest(...args) {
    passthroughCalls.push(args);
    const { EventEmitter } = require('node:events');
    const req = new EventEmitter();
    req.write = () => true;
    req.end = () => {
      process.nextTick(() => req.emit('error', new Error('passthrough hit original https.request')));
      return req;
    };
    req.destroy = () => req;
    req.setTimeout = () => req;
    return req;
  };
  globalThis.fetch = fetchImpl;

  try {
    const { prepare } = loadFreshNative();
    const native = prepare(
      ADAPTER,
      {
        max_frame: 65536,
        native: {
          scopes: [CALENDAR],
          files: {
            key: Buffer.from('k').toString('base64'),
            token: Buffer.from('initial-token').toString('base64'),
          },
          port: null,
          test_ca: null,
        },
      },
      {
        send(channel, id, payload) {
          sent.push({ channel, id, payload });
          return true;
        },
        failCall(message) {
          failed.push(message);
        },
        context: () => activeCall,
      },
    );
    await run({ native, sent, failed, passthroughCalls, setCall: (c) => { activeCall = c; } });
  } finally {
    https.request = origHttpsRequest;
    tls.connect = origTlsConnect;
    globalThis.fetch = origFetch;
    fs.promises.readFile = origReadFile;
    fs.promises.writeFile = origWriteFile;
    fs.promises.unlink = origUnlink;
    for (const key of Object.keys(process.env)) {
      if (!(key in origEnv)) delete process.env[key];
    }
    for (const [key, value] of Object.entries(origEnv)) {
      process.env[key] = value;
    }
    delete require.cache[NATIVE_PATH];
  }
}

function sendHttpsRequest(url, options, body) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, options, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
      res.on('error', reject);
    });
    req.on('error', reject);
    if (body != null) req.write(body);
    req.end();
  });
}

test('redirects oauth2 refresh_token POST to extension refreshToken and holds flush until saved', async () => {
  const fetchCalls = [];
  await withIsolatedNative(
    async (url, init) => {
      fetchCalls.push({ url, init });
      return new Response(
        JSON.stringify({ access_token: 'access-renewed', expiry_date: 1900000000000, token_type: 'Bearer' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
    async ({ native, sent, failed, passthroughCalls }) => {
      const body = new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: 'native-acc',
        client_id: 'unused',
      }).toString();
      // Start the request but do not await the response yet: the reply is
      // withheld until the save acknowledgment arrives.
      const resPromise = sendHttpsRequest(
        TOKEN_URL,
        { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } },
        body,
      );
      assert.equal(passthroughCalls.length, 0);
      assert.equal(failed.length, 0);
      assert.equal(fetchCalls.length, 1);
      assert.equal(fetchCalls[0].url, REFRESH_URL);
      assert.equal(fetchCalls[0].init.method, 'POST');
      assert.equal(fetchCalls[0].init.headers['Content-Type'], 'application/json');
      assert.deepEqual(JSON.parse(fetchCalls[0].init.body), { refresh_token: 'native-acc' });

      assert.equal(typeof native.flush, 'function');
      // Wait for the save frame to be sent before checking flush (execute()
      // runs asynchronously after fetch).
      let saveFrame;
      for (let i = 0; i < 50; i++) {
        saveFrame = sent.find((f) => f.channel === 'control' && f.payload.save?.name === 'token');
        if (saveFrame) break;
        await new Promise((resolve) => setImmediate(resolve));
      }
      assert.ok(saveFrame, 'expected token save frame to be sent');
      const flushPromise = native.flush();
      assert.ok(flushPromise && typeof flushPromise.then === 'function');
      let flushed = false;
      flushPromise.then(() => { flushed = true; });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(flushed, false);

      assert.equal(flushed, false);

      native.saved(saveFrame.id);
      const res = await resPromise;
      assert.equal(res.statusCode, 200);
      assert.equal(JSON.parse(res.body).access_token, 'access-renewed');
      await flushPromise;
      assert.equal(flushed, true);
    },
  );
});

test('outage (500 and rejected fetch) fails call, preserves token, and returns non-retryable 400', async () => {
  for (const mode of ['500', 'reject']) {
    await withIsolatedNative(
      async () => {
        if (mode === 'reject') throw new TypeError('fetch failed');
        return new Response('server error', { status: 500 });
      },
      async ({ sent, failed, passthroughCalls }) => {
        const body = new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: 'native-acc',
        }).toString();
        const res = await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
        assert.equal(passthroughCalls.length, 0);
        assert.equal(res.statusCode, 400);
        assert.equal(failed.length, 1);
        assert.match(failed[0], /the login could not be renewed right now \((500|503)\); try again later/);
        assert.equal(
          sent.some((f) => f.payload.save?.name === 'token' && f.payload.save?.data === null),
          false,
        );
      },
    );
  }
});

test('revoked (400 invalid_grant) clears token and waits for saved ack before failCall', async () => {
  const order = [];
  await withIsolatedNative(
    async () => new Response(JSON.stringify({ error: 'invalid_grant' }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    }),
    async ({ native, sent, failed, passthroughCalls }) => {
      const origFailCheck = () => failed.length;
      const body = new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: 'native-acc',
      }).toString();
      const resPromise = sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);

      let saveFrame;
      for (let i = 0; i < 50; i++) {
        saveFrame = sent.find((f) => f.channel === 'control' && f.payload.save?.name === 'token' && f.payload.save?.data === null);
        if (saveFrame) break;
        await new Promise((resolve) => setImmediate(resolve));
      }
      assert.equal(passthroughCalls.length, 0);
      assert.ok(saveFrame, 'expected token deletion save frame before failCall');
      assert.equal(origFailCheck(), 0, 'failCall must wait until saved ack for token deletion');
      order.push('saved');
      native.saved(saveFrame.id);

      const res = await resPromise;
      order.push('responded');
      assert.equal(res.statusCode, 400);
      assert.match(res.body, /No browser available for authentication/);
      assert.deepEqual(failed, ['Google refused this login; run the login command again']);
      assert.deepEqual(order, ['saved', 'responded']);
    },
  );
});

test('non-refresh POST to oauth2 token endpoint is denied and never calls refreshToken', async () => {
  for (const params of [
    { grant_type: 'authorization_code', code: 'abc' },
    { grant_type: 'refresh_token' },
  ]) {
    let fetchCount = 0;
    await withIsolatedNative(
      async () => {
        fetchCount++;
        return new Response('{}', { status: 200 });
      },
      async ({ failed, passthroughCalls }) => {
        const body = new URLSearchParams(params).toString();
        await assert.rejects(
          sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body),
          /this host is not allowed/,
        );
        assert.equal(fetchCount, 0);
        assert.equal(passthroughCalls.length, 0);
        assert.equal(failed.length, 0);
      },
    );
  }
});

test('non-token https.request passes through untouched', async () => {
  let fetchCount = 0;
  await withIsolatedNative(
    async () => {
      fetchCount++;
      return new Response('{}', { status: 200 });
    },
    async ({ passthroughCalls }) => {
      const req = https.request('https://www.googleapis.com/calendar/v3/users/me/calendarList', { method: 'GET' });
      req.on('error', () => {});
      req.end();
      assert.equal(fetchCount, 0);
      assert.equal(passthroughCalls.length, 1);
    },
  );
});
