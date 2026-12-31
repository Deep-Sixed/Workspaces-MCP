'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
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
const KEY_FILE = '/app/.gemini-cli-workspace-master-key';
const NATIVE_PATH = require.resolve('./native.js');

function loadFreshNative() {
  delete require.cache[NATIVE_PATH];
  return require('./native.js');
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function encryptTokenJson(obj, keyBuf = Buffer.alloc(32, 7)) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  const enc = cipher.update(JSON.stringify(obj), 'utf8', 'hex') + cipher.final('hex');
  const tag = cipher.getAuthTag().toString('hex');
  return `${iv.toString('hex')}:${tag}:${enc}`;
}

function makeAllZeroDebugState() {
  return {
    connections: 0,
    activeConnectionsByCall: 0,
    saving: 0,
    pendingTokenSaves: 0,
    pendingCiphertexts: 0,
    activeRefreshRequests: 0,
    activeFetches: 0,
  };
}

async function withIsolatedNative(fetchImpl, run, opts = {}) {
  const origHttpsRequest = https.request;
  const origTlsConnect = tls.connect;
  const origCreateCipheriv = crypto.createCipheriv;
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
  let onSend = opts.onSend || (() => true);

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
          return onSend(channel, id, payload);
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
      setOnSend: (fn) => { onSend = fn; },
    });
  } finally {
    https.request = origHttpsRequest;
    tls.connect = origTlsConnect;
    crypto.createCipheriv = origCreateCipheriv;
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
      assert.ok(fetchCalls[0].init.signal instanceof AbortSignal);
      assert.deepEqual(JSON.parse(fetchCalls[0].init.body), { refresh_token: 'native-acc' });
      assert.equal(res.statusCode, 200);
      assert.equal(JSON.parse(res.body).access_token, 'access-renewed');

      const flushPromise = native.flush(1);
      assert.ok(flushPromise && typeof flushPromise.then === 'function');
      let flushed = false;
      flushPromise.then(() => { flushed = true; });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(flushed, false);

      const writePromise = fs.promises.writeFile(
        TOKEN_FILE,
        encryptTokenJson({ access_token: 'access-renewed', refresh_token: 'native-acc' }),
      );
      const saveFrame = sent.find((f) => f.channel === 'control' && f.payload.save?.name === 'token');
      assert.ok(saveFrame);
      assert.equal(flushed, false);

      native.saved(saveFrame.id);
      await writePromise;
      const flushResult = await flushPromise;
      assert.equal(flushed, true);
      assert.equal(flushResult.ok, true);
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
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
      async ({ native, sent, failed, passthroughCalls }) => {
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
        assert.deepEqual(native.debugState(), makeAllZeroDebugState());
      },
    );
  }
});

test('revoked (400 invalid_grant) clears token and waits for saved ack before failCall', async () => {
  const order = [];
  const saveSeen = deferred();
  await withIsolatedNative(
    async () => new Response(JSON.stringify({ error: 'invalid_grant' }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    }),
    async ({ native, sent, failed, passthroughCalls, setOnSend }) => {
      setOnSend((channel, id, payload) => {
        if (channel === 'control' && payload.save?.name === 'token' && payload.save?.data === null) {
          saveSeen.resolve(id);
        }
        return true;
      });
      const body = new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: 'native-acc',
      }).toString();
      const resPromise = sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);

      const saveId = await saveSeen.promise;
      assert.equal(passthroughCalls.length, 0);
      assert.equal(failed.length, 0, 'failCall must wait until saved ack for token deletion');
      order.push('saved');
      native.saved(saveId);

      const res = await resPromise;
      order.push('responded');
      assert.equal(res.statusCode, 400);
      assert.match(res.body, /No browser available for authentication/);
      assert.deepEqual(failed, ['Google refused this login; run the login command again']);
      assert.deepEqual(order, ['saved', 'responded']);
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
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

test('N1 rejects query, fragment, dot-segment, double-slash, userinfo, and conflicting URL/options variants', async () => {
  const variants = [
    ['https://oauth2.googleapis.com/token?a=1', { method: 'POST' }],
    ['https://oauth2.googleapis.com/token?', { method: 'POST' }],
    ['https://oauth2.googleapis.com/a/../token', { method: 'POST' }],
    ['https://oauth2.googleapis.com//token', { method: 'POST' }],
    ['https://oauth2.googleapis.com/token#frag', { method: 'POST' }],
    ['https://user@oauth2.googleapis.com/token', { method: 'POST' }],
    ['https://oauth2.googleapis.com/other', { method: 'POST', path: '/token' }],
    ['https://oauth2.googleapis.com/token', { method: 'POST', path: '/other' }],
    ['https://oauth2.googleapis.com/token', { method: 'POST', hostname: 'evil.example' }],
    ['https://oauth2.googleapis.com/token', { method: 'POST', host: 'evil.example:443' }],
    ['https://oauth2.googleapis.com/token', { method: 'POST', port: 8443 }],
    ['https://oauth2.googleapis.com/token', { method: 'POST', protocol: 'http:' }],
    ['https://oauth2.googleapis.com/token', { method: 'POST', headers: { Host: 'evil.example' } }],
    ['https://oauth2.googleapis.com/token', { method: 'POST', socketPath: '/tmp/x.sock' }],
    [new URL('https://oauth2.googleapis.com/token'), { method: 'POST', path: '/other' }],
    [new URL('https://oauth2.googleapis.com/token'), { method: 'POST', hostname: 'evil.example' }],
    [new URL('https://oauth2.googleapis.com/token'), { method: 'POST', port: 8443 }],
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

  // Valid normalized URL object (no conflicting options) is intercepted safely.
  let validFetch = 0;
  await withIsolatedNative(
    async () => {
      validFetch++;
      return new Response(JSON.stringify({ access_token: 'url-ok' }), { status: 200 });
    },
    async ({ native, passthroughCalls }) => {
      const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'native-acc' }).toString();
      const res = await sendHttpsRequest(new URL('https://oauth2.googleapis.com/token'), { method: 'POST' }, body);
      assert.equal(validFetch, 1);
      assert.equal(passthroughCalls.length, 0);
      assert.equal(res.statusCode, 200);
      native.cancelWait(1);
    },
  );
});

test('N2 accepts adapter form and rejects conflicting duplicate keys, unknown keys, and bad percent escapes', async () => {
  await withIsolatedNative(
    async () => new Response(JSON.stringify({ access_token: 'n2-ok' }), { status: 200 }),
    async ({ native }) => {
      const body = new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: 'native-acc',
        client_id: 'cid',
        client_secret: 'csec',
      }).toString();
      const res = await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      assert.equal(res.statusCode, 200);
      native.cancelWait(1);
    },
  );
  const badBodies = [
    '',
    'grant_type=refresh_token&grant_type=client_credentials&refresh_token=native-acc',
    'grant_type=client_credentials&grant_type=refresh_token&refresh_token=native-acc',
    'grant_type=refresh_token&refresh_token=a&refresh_token=b',
    'grant_type=refresh_token&refresh_token=native-acc&foo=bar',
    'grant_type=refresh_token&refresh_token=%E0%A4%A',
    'grant_type=refresh_token&bareflag',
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

test('N3 binds renewal to initiating credential state and blocks stale 200 and stale 400 invalid_grant', async () => {
  // (a) Missing call / closed call / absent token / mismatched refresh_token.
  const jsonTok = Buffer.from(JSON.stringify({ refresh_token: 'expected-rt' })).toString('base64');
  const cases = [
    { name: 'no active call', opts: { initialCall: null }, rt: 'native-acc' },
    { name: 'closed call', opts: { initialCall: { id: 1 } }, setup: ({ openSet }) => openSet.delete(1), rt: 'native-acc' },
    { name: 'missing stored token', opts: { initialToken: null }, rt: 'native-acc' },
    { name: 'mismatched refresh_token', opts: { initialToken: jsonTok }, rt: 'wrong-rt' },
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
        const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tc.rt }).toString();
        await assert.rejects(sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body), /no active renewal state/, tc.name);
        assert.equal(fetchCount, 0, tc.name);
        assert.equal(ctx.sent.length, 0, tc.name);
      },
      tc.opts,
    );
  }

  // (b) Stale 200 arriving after a newer credential save must NOT register a tracker or overwrite credentials.
  const gate200 = deferred();
  const started200 = deferred();
  await withIsolatedNative(
    async () => {
      started200.resolve();
      return gate200.promise;
    },
    async ({ native, sent }) => {
      const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'expected-rt' }).toString();
      const staleReq = sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      await started200.promise;

      // Newer credential save commits while stale renewal is in flight.
      const newerWrite = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ refresh_token: 'new-rt', access_token: 'new-at' }));
      const saveFrame = sent.find((f) => f.channel === 'control' && f.payload.save?.name === 'token');
      native.saved(saveFrame.id);
      await newerWrite;

      gate200.resolve(new Response(JSON.stringify({ access_token: 'stale-at' }), { status: 200 }));
      await assert.rejects(staleReq, /stale renewal state/);
      assert.equal(native.flush(1), null);
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
    },
    { initialToken: jsonTok },
  );

  // (c) Stale 400 invalid_grant arriving after a newer credential save must NOT delete newer credentials.
  const gate400 = deferred();
  const started400 = deferred();
  await withIsolatedNative(
    async () => {
      started400.resolve();
      return gate400.promise;
    },
    async ({ native, sent, failed }) => {
      const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'expected-rt' }).toString();
      const staleReq = sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      await started400.promise;

      const newerWrite = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ refresh_token: 'new-rt', access_token: 'new-at' }));
      const saveFrame = sent.find((f) => f.channel === 'control' && f.payload.save?.name === 'token');
      native.saved(saveFrame.id);
      await newerWrite;

      gate400.resolve(new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 }));
      await assert.rejects(staleReq, /stale renewal state/);
      assert.equal(sent.some((f) => f.payload.save?.name === 'token' && f.payload.save?.data === null), false);
      assert.equal(failed.length, 0);
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
    },
    { initialToken: jsonTok },
  );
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

test('N5 non-FIFO correlation: overlapping renewals in one call, unrelated write, reversed/duplicate/late/negative acks, and concurrent calls', async () => {
  // (a) Two overlapping renewals inside ONE call (encrypted payloads), unrelated write ignored, reversed ack order.
  let seq = 0;
  await withIsolatedNative(
    async () => {
      seq += 1;
      return new Response(
        JSON.stringify({ access_token: `access-r${seq}`, expiry_date: 1900000000000, token_type: 'Bearer' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
    async ({ native, sent }) => {
      const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'native-acc' }).toString();
      await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      const flush1 = native.flush(1);
      let done1 = false;
      flush1.then(() => { done1 = true; });

      // Unrelated write during outstanding renewals must NOT satisfy them.
      const unrelWrite = fs.promises.writeFile(TOKEN_FILE, encryptTokenJson({ access_token: 'unrelated-at' }));
      const keyWrite = fs.promises.writeFile(KEY_FILE, 'k2');
      const unrelSave = sent.find((f) => f.payload.save?.name === 'token');
      const keySave = sent.find((f) => f.payload.save?.name === 'key');
      native.saved(999);
      native.saved(unrelSave.id);
      native.saved(keySave.id);
      await Promise.all([unrelWrite, keyWrite]);
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(done1, false, 'unrelated token write must not satisfy pending renewals');

      // Write R2 BEFORE R1 (reversed order!), then ack R2 before R1.
      const writeR2 = fs.promises.writeFile(TOKEN_FILE, encryptTokenJson({ access_token: 'access-r2' }));
      const writeR1 = fs.promises.writeFile(TOKEN_FILE, encryptTokenJson({ access_token: 'access-r1' }));
      const tokSaves = sent.filter((f) => f.payload.save?.name === 'token');
      const saveR2 = tokSaves[1];
      const saveR1 = tokSaves[2];
      native.saved(saveR2.id);
      native.saved(saveR2.id); // duplicate ack ignored
      await writeR2;
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(done1, false, 'flush must still wait for R1 save ack');

      native.saved(saveR1.id);
      await writeR1;
      assert.deepEqual(await flush1, { ok: true });
      assert.equal(done1, true);
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
    },
  );

  // (b) Negative ack rejects writeFile and fails flush.
  await withIsolatedNative(
    async () => new Response(JSON.stringify({ access_token: 'neg-at' }), { status: 200 }),
    async ({ native, sent }) => {
      const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'native-acc' }).toString();
      await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      const flushP = native.flush(1);
      const writeP = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ access_token: 'neg-at' }));
      const tokSave = sent.find((f) => f.payload.save?.name === 'token');
      native.saved(tokSave.id, { type: 'saved', ok: false, error: 'disk full' });
      await assert.rejects(writeP, /disk full/);
      const flushRes = await flushP;
      assert.equal(flushRes.ok, false);
      assert.equal(flushRes.reason, 'save_failed');
      // Late positive ack cannot revive settled entry.
      native.saved(tokSave.id, { type: 'saved', ok: true });
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
    },
  );

  // (c) Concurrent calls remain isolated.
  let cseq = 0;
  await withIsolatedNative(
    async () => {
      cseq += 1;
      return new Response(JSON.stringify({ access_token: `call-at-${cseq}` }), { status: 200 });
    },
    async ({ native, sent, openSet, setCall }) => {
      openSet.add(2);
      const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'native-acc' }).toString();

      setCall({ id: 1 });
      await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      const flush1 = native.flush(1);
      let done1 = false;
      flush1.then(() => { done1 = true; });
      const write1 = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ access_token: 'call-at-1' }));

      setCall({ id: 2 });
      await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      const flush2 = native.flush(2);
      const write2 = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ access_token: 'call-at-2' }));

      const tokSaves = sent.filter((f) => f.payload.save?.name === 'token');
      native.saved(tokSaves[1].id);
      await write2;
      assert.deepEqual(await flush2, { ok: true });
      assert.equal(done1, false, 'call 2 save ack must not resolve call 1 flush');

      native.saved(tokSaves[0].id);
      await write1;
      assert.deepEqual(await flush1, { ok: true });
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
    },
  );
});

test('N6 bounded persistence handles unwritten, missing-ack, timeout-before-flush, send failure, clearToken timeout, unlink timeout, and disconnect', async () => {
  const prevTimeout = process.env.WSMCP_TOKEN_SAVE_TIMEOUT_MS;
  process.env.WSMCP_TOKEN_SAVE_TIMEOUT_MS = '60';
  const keepalive = setInterval(() => {}, 40);
  const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'native-acc' }).toString();
  try {
    // (a) No writeFile('token') ever called.
    await withIsolatedNative(
      async () => new Response(JSON.stringify({ access_token: 'a1' }), { status: 200 }),
      async ({ native }) => {
        await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
        assert.deepEqual(await native.flush(1), { ok: false, reason: 'unwritten_timeout' });
        assert.deepEqual(native.debugState(), makeAllZeroDebugState());
      },
    );

    // (b) writeFile('token') called, saved ack never arrives (bounded rejection).
    await withIsolatedNative(
      async () => new Response(JSON.stringify({ access_token: 'a2' }), { status: 200 }),
      async ({ native }) => {
        await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
        const writeP = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ access_token: 'a2' }));
        const flushP = native.flush(1);
        await assert.rejects(writeP, /timed out/);
        const flushRes = await flushP;
        assert.equal(flushRes.ok, false);
        assert.equal(flushRes.reason, 'ack_timeout');
        assert.deepEqual(native.debugState(), makeAllZeroDebugState());
      },
    );

    // (c) Timeout fires BEFORE flush(1) is called — still fails closed.
    await withIsolatedNative(
      async () => new Response(JSON.stringify({ access_token: 'a3' }), { status: 200 }),
      async ({ native }) => {
        await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
        const writeP = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ access_token: 'a3' }));
        await assert.rejects(writeP, /timed out/);
        const flushRes = await native.flush(1);
        assert.equal(flushRes.ok, false);
        assert.equal(flushRes.reason, 'ack_timeout');
        assert.deepEqual(native.debugState(), makeAllZeroDebugState());
      },
    );

    // (d) send() returns false (transmission failure) fails immediately without dangling entries.
    await withIsolatedNative(
      async () => new Response(JSON.stringify({ access_token: 'a4' }), { status: 200 }),
      async ({ native, setOnSend }) => {
        await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
        setOnSend(() => false);
        const writeP = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ access_token: 'a4' }));
        await assert.rejects(writeP, /failed to send/);
        const flushRes = await native.flush(1);
        assert.equal(flushRes.ok, false);
        assert.equal(flushRes.reason, 'send_failed');
        assert.deepEqual(native.debugState(), makeAllZeroDebugState());
      },
    );

    // (e) Revoked-token clearToken() timeout fails closed instead of hanging or reporting refused login.
    await withIsolatedNative(
      async () => new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 }),
      async ({ native, failed }) => {
        const res = await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
        assert.equal(res.statusCode, 400);
        assert.deepEqual(failed, ['the login state could not be updated; try again later']);
        assert.deepEqual(native.debugState(), makeAllZeroDebugState());
      },
    );

    // (f) unlink() timeout rejects boundedly and cleans bookkeeping.
    await withIsolatedNative(
      async () => new Response('{}', { status: 200 }),
      async ({ native }) => {
        await assert.rejects(fs.promises.unlink(TOKEN_FILE), /timed out/);
        assert.deepEqual(native.debugState(), makeAllZeroDebugState());
      },
    );

    // (g) disconnect() immediately settles pending saves and trackers.
    await withIsolatedNative(
      async () => new Response(JSON.stringify({ access_token: 'a7' }), { status: 200 }),
      async ({ native }) => {
        await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
        const writeP = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ access_token: 'a7' }));
        const flushP = native.flush(1);
        native.disconnect();
        await assert.rejects(writeP, /disconnected/);
        const flushRes = await flushP;
        assert.equal(flushRes.ok, false);
        assert.equal(flushRes.reason, 'transport_disconnected');
        assert.deepEqual(native.debugState(), makeAllZeroDebugState());
      },
    );
  } finally {
    clearInterval(keepalive);
    if (prevTimeout === undefined) delete process.env.WSMCP_TOKEN_SAVE_TIMEOUT_MS;
    else process.env.WSMCP_TOKEN_SAVE_TIMEOUT_MS = prevTimeout;
  }
});

test('N7 end-to-end cancellation aborts underlying fetch, closes relay connection, rejects pending save, preserves unrelated call and committed save', async () => {
  const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'native-acc' }).toString();

  // (a) Redirected TokenRefreshRequest fetch AbortSignal fires on cancelWait.
  const fetchStarted = deferred();
  const fetchAborted = deferred();
  await withIsolatedNative(
    async (_url, init) => new Promise((_resolve, reject) => {
      const onAbort = () => {
        fetchAborted.resolve(init.signal.aborted);
        reject(init.signal.reason || new Error('the MCP call was cancelled'));
      };
      if (init.signal.aborted) return onAbort();
      init.signal.addEventListener('abort', onAbort, { once: true });
      fetchStarted.resolve();
    }),
    async ({ native }) => {
      const reqPromise = sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      await fetchStarted.promise;
      native.cancelWait(1);
      native.cancelWait(1); // idempotent
      assert.equal(await fetchAborted.promise, true);
      await assert.rejects(reqPromise, /the MCP call was cancelled/);
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
    },
  );

  // (b) keepLoginWhenUnreachable direct /refreshToken fetch AbortSignal fires on cancelWait without failCall.
  const directStarted = deferred();
  const directAborted = deferred();
  await withIsolatedNative(
    async (_url, init) => new Promise((_resolve, reject) => {
      const onAbort = () => {
        directAborted.resolve(init.signal.aborted);
        reject(init.signal.reason || new Error('the MCP call was cancelled'));
      };
      if (init.signal.aborted) return onAbort();
      init.signal.addEventListener('abort', onAbort, { once: true });
      directStarted.resolve();
    }),
    async ({ native, failed }) => {
      const p = globalThis.fetch(REFRESH_URL, { method: 'POST', body: '{}' });
      await directStarted.promise;
      native.cancelWait(1);
      assert.equal(await directAborted.promise, true);
      await assert.rejects(p, /cancelled/);
      assert.equal(failed.length, 0);
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
    },
  );

  // (c) Relay Connection opened during call 1 is closed on cancelWait(1); call 2 stays intact.
  await withIsolatedNative(
    async () => new Response('{}', { status: 200 }),
    async ({ native, sent, setCall }) => {
      setCall({ id: 1 });
      const s1 = tls.connect({ host: 'www.googleapis.com', port: 443 });
      s1.on('error', () => {});
      setCall({ id: 2 });
      const s2 = tls.connect({ host: 'www.googleapis.com', port: 443 });
      s2.on('error', () => {});
      const openFrames = sent.filter((f) => f.channel === 'relay' && f.payload.open);
      assert.equal(openFrames.length, 2);

      native.cancelWait(1);
      const closeFrames = sent.filter((f) => f.channel === 'relay' && f.payload.close);
      assert.equal(closeFrames.length, 1);
      assert.equal(closeFrames[0].id, openFrames[0].id);

      // Clean up call 2 connection and confirm baseline bookkeeping.
      native.cancelWait(2);
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
    },
  );

  // (d) Already-committed save is NOT reverted by cancelWait(1); uncommitted pending save IS rejected.
  await withIsolatedNative(
    async () => new Response(JSON.stringify({ access_token: 'committed-at' }), { status: 200 }),
    async ({ native, sent }) => {
      await sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      const w1 = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ access_token: 'committed-at' }));
      const s1 = sent.find((f) => f.payload.save?.name === 'token');
      native.saved(s1.id);
      await w1;
      assert.equal(native.flush(1), null);

      const committedB64 = await fs.promises.readFile(TOKEN_FILE, 'base64');
      const w2 = fs.promises.writeFile(TOKEN_FILE, JSON.stringify({ access_token: 'uncommitted-at' }));
      native.cancelWait(1);
      await assert.rejects(w2, /cancelled/);
      assert.equal(await fs.promises.readFile(TOKEN_FILE, 'base64'), committedB64);
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
    },
  );

  // (e) Delayed 200 from an uncooperative transport after cancelWait cannot restore state or register a tracker.
  const lateStarted = deferred();
  const lateResponse = deferred();
  await withIsolatedNative(
    async () => {
      lateStarted.resolve();
      return lateResponse.promise;
    },
    async ({ native, sent, failed }) => {
      const reqPromise = sendHttpsRequest(TOKEN_URL, { method: 'POST' }, body);
      await lateStarted.promise;
      native.cancelWait(1);
      await assert.rejects(reqPromise, /the MCP call was cancelled/);
      lateResponse.resolve(new Response(JSON.stringify({ access_token: 'late-at' }), { status: 200 }));
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(native.flush(1), null);
      assert.equal(sent.length, 0);
      assert.equal(failed.length, 0);
      assert.deepEqual(native.debugState(), makeAllZeroDebugState());
    },
  );
});
