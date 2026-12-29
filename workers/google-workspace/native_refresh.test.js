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

async function withIsolatedNative(fetchImpl, run, opts = {}) {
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
  const openSet = new Set([1]);
  let activeCall = opts.initialCall !== undefined ? opts.initialCall : { id: 1 };
  const isCallOpen = opts.isCallOpen || ((id) => openSet.has(id));
  const initialToken = opts.initialToken !== undefined
    ? opts.initialToken
    : Buffer.from('initial-token').toString('base64');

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
            token: initialToken,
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
        isCallOpen,
      },
    );
    await run({
      native,
      sent,
      failed,
      passthroughCalls,
      openSet,
      setCall: (c) => { activeCall = c; },
    });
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
      const res = await sendHttpsRequest(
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
      assert.equal(res.statusCode, 200);
      assert.equal(JSON.parse(res.body).access_token, 'access-renewed');

      assert.equal(typeof native.flush, 'function');
      const flushPromise = native.flush(1);
      assert.ok(flushPromise && typeof flushPromise.then === 'function');
      let flushed = false;
      flushPromise.then(() => { flushed = true; });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(flushed, false);

      const writePromise = fs.promises.writeFile(TOKEN_FILE, 'encrypted-new-token');
      const saveFrame = sent.find((f) => f.channel === 'control' && f.payload.save?.name === 'token');
      assert.ok(saveFrame);
      assert.equal(flushed, false);

      native.saved(saveFrame.id);
      await writePromise;
      const flushResult = await flushPromise;
      assert.equal(flushed, true);
      assert.equal(flushResult.ok, true);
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

test('N1 rejects query, fragment, dot-segment, double-slash, userinfo, and option path variants', async () => {
  const variants = [
    ['https://oauth2.googleapis.com/token?a=1', { method: 'POST' }],
    ['https://oauth2.googleapis.com/token?', { method: 'POST' }],
    ['https://oauth2.googleapis.com/a/../token', { method: 'POST' }],
    ['https://oauth2.googleapis.com//token', { method: 'POST' }],
    ['https://oauth2.googleapis.com/token#frag', { method: 'POST' }],
    ['https://user@oauth2.googleapis.com/token', { method: 'POST' }],
    [{ hostname: 'oauth2.googleapis.com', port: 443, method: 'POST', path: '/token?x=1' }],
    [{ hostname: 'oauth2.googleapis.com', port: 443, method: 'POST', path: '/a/../token' }],
    [{ hostname: 'oauth2.googleapis.com', port: 443, method: 'POST', path: '//token' }],
    [{ hostname: 'oauth2.googleapis.com', port: 443, method: 'POST', path: '/token#x' }],
    [{ hostname: 'oauth2.googleapis.com', port: 443, method: 'POST', path: '/token', auth: 'u:p' }],
  ];
  let fetchCount = 0;
  await withIsolatedNative(
    async () => {
      fetchCount++;
      return new Response('{}', { status: 200 });
    },
    async ({ passthroughCalls }) => {
      for (const args of variants) {
        const req = https.request(...args);
        req.on('error', () => {});
        req.end();
      }
      assert.equal(fetchCount, 0);
      assert.equal(passthroughCalls.length, variants.length);
    },
  );
});

test('N2 rejects conflicting duplicate grant_type, duplicate refresh_token, and unexpected body keys', async () => {
  const badBodies = [
    'grant_type=refresh_token&grant_type=client_credentials&refresh_token=native-acc',
    'grant_type=client_credentials&grant_type=refresh_token&refresh_token=native-acc',
    'grant_type=refresh_token&refresh_token=a&refresh_token=b',
    'grant_type=refresh_token&refresh_token=native-acc&foo=bar',
  ];
  for (const body of badBodies) {
    let fetchCount = 0;
    await withIsolatedNative(
      async () => {
        fetchCount++;
        return new Response('{}', { status: 200 });
      },
      async ({ failed, passthroughCalls }) => {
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

test('N3 rejects refresh when call context is missing, closed, or stored token is absent', async () => {
  const validBody = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: 'native-acc',
  }).toString();
  const cases = [
    { name: 'no active call', opts: { initialCall: null } },
    { name: 'closed call', opts: { initialCall: { id: 1 } }, setup: ({ openSet }) => openSet.delete(1) },
    { name: 'missing stored token', opts: { initialToken: null } },
  ];
  for (const tc of cases) {
    let fetchCount = 0;
    await withIsolatedNative(
      async () => {
        fetchCount++;
        return new Response('{}', { status: 200 });
      },
      async (ctx) => {
        if (tc.setup) tc.setup(ctx);
        await assert.rejects(
          sendHttpsRequest(TOKEN_URL, { method: 'POST' }, validBody),
          /no active renewal state/,
          tc.name,
        );
        assert.equal(fetchCount, 0, tc.name);
        assert.equal(ctx.sent.length, 0, tc.name);
      },
      tc.opts,
    );
  }
});

test('N4 HTTP 400 clears credentials only for exact invalid_grant in both redirect and fetch paths', async () => {
  const bad400Bodies = [
    JSON.stringify({ error: 'invalid_request' }),
    'bad request',
    '',
  ];
  const validBody = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: 'native-acc',
  }).toString();
  for (const errBody of bad400Bodies) {
    await withIsolatedNative(
      async () => new Response(errBody, { status: 400, headers: { 'content-type': 'application/json' } }),
      async ({ sent, failed }) => {
        const res = await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, validBody);
        assert.equal(res.statusCode, 400);
        assert.equal(failed.length, 1);
        assert.match(failed[0], /the login could not be renewed right now \(400\); try again later/);
        assert.equal(sent.some((f) => f.payload.save?.name === 'token' && f.payload.save?.data === null), false);
      },
    );
    await withIsolatedNative(
      async () => new Response(errBody, { status: 400, headers: { 'content-type': 'application/json' } }),
      async ({ sent, failed }) => {
        await assert.rejects(
          globalThis.fetch(REFRESH_URL, { method: 'POST', body: '{}' }),
          /the login could not be renewed right now \(400\); try again later/,
        );
        assert.equal(failed.length, 1);
        assert.equal(sent.some((f) => f.payload.save?.name === 'token' && f.payload.save?.data === null), false);
      },
    );
  }
  await withIsolatedNative(
    async () => new Response(JSON.stringify({ error: 'invalid_grant' }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    }),
    async () => {
      const response = await globalThis.fetch(REFRESH_URL, { method: 'POST', body: '{}' });
      assert.equal(response.status, 400);
    },
  );
});

test('N5 saveId correlation isolates concurrent calls and ignores unrelated acks', async () => {
  await withIsolatedNative(
    async () => new Response(
      JSON.stringify({ access_token: 'access-renewed', expiry_date: 1900000000000, token_type: 'Bearer' }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    ),
    async ({ native, sent, openSet, setCall }) => {
      openSet.add(2);
      const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'native-acc' }).toString();

      setCall({ id: 1 });
      await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      const flush1 = native.flush(1);
      let done1 = false;
      flush1.then(() => { done1 = true; });
      const write1 = fs.promises.writeFile(TOKEN_FILE, 'tok-1');
      const save1 = sent.filter((f) => f.payload.save?.name === 'token')[0];

      setCall({ id: 2 });
      await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      const flush2 = native.flush(2);
      let done2 = false;
      flush2.then(() => { done2 = true; });
      const write2 = fs.promises.writeFile(TOKEN_FILE, 'tok-2');
      const save2 = sent.filter((f) => f.payload.save?.name === 'token')[1];

      const keyWrite = fs.promises.writeFile('/app/.gemini-cli-workspace-master-key', 'k2');
      const keySave = sent.find((f) => f.payload.save?.name === 'key');

      native.saved(999);
      native.saved(keySave.id);
      await keyWrite;
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(done1, false);
      assert.equal(done2, false);

      native.saved(save2.id);
      await write2;
      const res2 = await flush2;
      assert.equal(res2.ok, true);
      assert.equal(done2, true);
      assert.equal(done1, false, 'call 2 save ack must not resolve call 1 flush');

      native.saved(save1.id);
      await write1;
      const res1 = await flush1;
      assert.equal(res1.ok, true);
      assert.equal(done1, true);
    },
  );
});

test('N6 fail-closed persistence timeout handles unwritten, missing-ack, and timeout-before-flush', async () => {
  const prevTimeout = process.env.WSMCP_TOKEN_SAVE_TIMEOUT_MS;
  process.env.WSMCP_TOKEN_SAVE_TIMEOUT_MS = '80';
  const keepalive = setInterval(() => {}, 50);
  try {
    const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'native-acc' }).toString();
    // (a) No writeFile('token') ever called.
    await withIsolatedNative(
      async () => new Response(
        JSON.stringify({ access_token: 'a1', expiry_date: 1900000000000, token_type: 'Bearer' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
      async ({ native }) => {
        await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
        const res = await native.flush(1);
        assert.deepEqual(res, { ok: false, reason: 'unwritten_timeout' });
      },
    );
    // (b) writeFile('token') called, saved ack never arrives.
    await withIsolatedNative(
      async () => new Response(
        JSON.stringify({ access_token: 'a2', expiry_date: 1900000000000, token_type: 'Bearer' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
      async ({ native }) => {
        await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
        fs.promises.writeFile(TOKEN_FILE, 'tok-unacked');
        const res = await native.flush(1);
        assert.deepEqual(res, { ok: false, reason: 'ack_timeout' });
      },
    );
    // (c) Timeout fires BEFORE flush(1) is called — still fails closed.
    await withIsolatedNative(
      async () => new Response(
        JSON.stringify({ access_token: 'a3', expiry_date: 1900000000000, token_type: 'Bearer' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
      async ({ native }) => {
        await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
        fs.promises.writeFile(TOKEN_FILE, 'tok-late-flush');
        await new Promise((resolve) => setTimeout(resolve, 140));
        const res = await native.flush(1);
        assert.deepEqual(res, { ok: false, reason: 'ack_timeout' });
      },
    );
  } finally {
    clearInterval(keepalive);
    if (prevTimeout === undefined) delete process.env.WSMCP_TOKEN_SAVE_TIMEOUT_MS;
    else process.env.WSMCP_TOKEN_SAVE_TIMEOUT_MS = prevTimeout;
  }
});

test('N7 cancelWait resolves pending flush and destroys in-flight refresh request', async () => {
  let releaseFetch;
  const fetchStarted = new Promise((resolve) => { releaseFetch = resolve; });
  await withIsolatedNative(
    async () => {
      releaseFetch();
      return new Promise(() => {});
    },
    async ({ native }) => {
      const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'native-acc' }).toString();
      const reqPromise = sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      await fetchStarted;
      native.cancelWait(1);
      await assert.rejects(reqPromise, /the MCP call was cancelled/);
    },
  );
  await withIsolatedNative(
    async () => new Response(
      JSON.stringify({ access_token: 'a4', expiry_date: 1900000000000, token_type: 'Bearer' }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    ),
    async ({ native }) => {
      const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'native-acc' }).toString();
      await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      const flushPromise = native.flush(1);
      native.cancelWait(1);
      assert.deepEqual(await flushPromise, { ok: false, reason: 'cancelled' });
    },
  );
});
