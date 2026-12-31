// Drives the real server in native mode. The test plays the controller and
// refuses or answers its connections, so nothing here needs a network.
//   WORKSPACE_ADAPTER=<checkout>/workspace-server/dist/index.js node --test workers/google-workspace/*.test.js
'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const nodeTest = require('node:test');

const test = (name, run) => nodeTest(name, { timeout: 8000 }, run);
const CALENDAR = 'https://www.googleapis.com/auth/calendar.readonly';
const GMAIL = 'https://www.googleapis.com/auth/gmail.readonly';
const guests = [];
const tempDirs = [];
nodeTest.after(() => {
  guests.forEach((guest) => guest.process.kill());
  tempDirs.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true }));
});
const SERVICE = 'google-workspace-extension.geminicli.com';

function makeTempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wsmcp-native-test-'));
  tempDirs.push(dir);
  return dir;
}

class Guest {
  constructor(native, onOpen = () => 'refused by the test', { extraRequires = [], env = {}, onSave = null } = {}) {
    this.files = { ...native.files };
    this.opened = [];
    this.replies = new Map();
    this.replyLog = new Map();
    this.onSave = onSave;
    this.next = 0;
    const requireArgs = [
      '--require', path.join(__dirname, 'offline.js'),
      ...extraRequires.flatMap((file) => ['--require', file]),
    ];
    this.process = spawn(
      process.execPath,
      [...requireArgs, path.join(__dirname, 'shim.js')],
      // A proxy, if one is set, must make no difference.
      { stdio: ['pipe', 'pipe', 'inherit'], env: { ...process.env, HTTPS_PROXY: 'http://127.0.0.1:9', https_proxy: 'http://127.0.0.1:9', ...env } },
    );
    guests.push(this);
    this.exited = new Promise((resolve) => this.process.on('exit', resolve));
    this.address = new Promise((resolve) => { this.offer = resolve; });
    this.ready = new Promise((resolve) => { this.isReady = resolve; });
    let buffered = '';
    this.process.stdout.on('data', (chunk) => {
      buffered += chunk;
      const lines = buffered.split('\n');
      buffered = lines.pop();
      for (const line of lines) this.receive(JSON.parse(line), onOpen);
    });
    this.write('control', 0, {
      type: 'init', protocol: 1, lease: 'x', max_frame: 65536, native: { port: null, test_ca: null, ...native },
    });
  }

  receive({ channel, id, payload }, onOpen) {
    if (channel === 'mcp') {
      const list = this.replyLog.get(id) || [];
      list.push(payload);
      this.replyLog.set(id, list);
      const resolve = this.replies.get(id);
      if (resolve) {
        this.replies.delete(id);
        resolve(payload);
      }
    } else if (payload.ready) {
      this.isReady();
    } else if (payload.login_url) {
      this.offer(payload.login_url);
    } else if (payload.save) {
      this.files[payload.save.name] = payload.save.data;
      const ack = () => this.write('control', id, { type: 'saved' });
      if (this.onSave) this.onSave(payload.save, id, ack);
      else ack();
    } else if (payload.open) {
      this.opened.push(`${payload.open.host}:${payload.open.port}`);
      this.write('relay', id, { closed: onOpen(payload.open) });
    }
  }

  write(channel, id, payload) {
    this.process.stdin.write(JSON.stringify({ channel, id, payload }) + '\n');
  }

  async startRequest(method, params) {
    await this.ready;
    const id = ++this.next;
    const reply = new Promise((resolve) => this.replies.set(id, resolve));
    this.write('mcp', id, { jsonrpc: '2.0', id, method, params });
    return { id, reply };
  }

  async request(method, params) {
    const { reply } = await this.startRequest(method, params);
    return reply;
  }

  startCall(name, args = {}) {
    return this.startRequest('tools/call', { name, arguments: args });
  }

  call(name, args = {}) {
    return this.request('tools/call', { name, arguments: args });
  }

  cancel(id) {
    this.write('mcp', 0, { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: id } });
  }

  stop() {
    this.process.stdin.end();
    return this.exited;
  }
}

const freePort = () => new Promise((resolve) => {
  const server = net.createServer().listen(0, '127.0.0.1', () => {
    const { port } = server.address();
    server.close(() => resolve(port));
  });
});

/** Sign in like the login command does. Every connection is refused. */
async function signIn(scopes, expiresIn) {
  const port = await freePort();
  const guest = new Guest({ scopes, files: {}, port });
  const done = guest.call('auth_refreshToken');
  const address = new URL(await guest.address);
  const state = JSON.parse(Buffer.from(address.searchParams.get('state'), 'base64'));
  const query = new URLSearchParams({
    access_token: 'access-x', refresh_token: 'native-x', scope: scopes.join(' '), token_type: 'Bearer',
    expiry_date: String(Date.now() + expiresIn), state: state.csrf,
  });
  guest.write('control', 0, { type: 'callback', query: String(query) });
  const reply = await done;
  await guest.stop();
  return { address, state, port, reply, guest };
}

test('the address asks for exactly the scopes of the workspace', async () => {
  for (const scopes of [[CALENDAR], [GMAIL], [CALENDAR, GMAIL]]) {
    const { address, state, port, guest } = await signIn(scopes, 3600_000);
    assert.equal(address.origin + address.pathname, 'https://accounts.google.com/o/oauth2/v2/auth');
    assert.deepEqual(address.searchParams.get('scope').split(' ').sort(), scopes);
    assert.equal(address.searchParams.get('redirect_uri'), `https://${SERVICE}`);
    assert.deepEqual({ ...state, csrf: '' }, { uri: `http://127.0.0.1:${port}/oauth2callback`, manual: false, csrf: '' });
    // It saved its login through the pipe, encrypted, and then tried to renew.
    assert.equal(Buffer.from(guest.files.key, 'base64').length, 32);
    assert.ok(!Buffer.from(guest.files.token, 'base64').toString().includes('native-x'));
    assert.deepEqual(new Set(guest.opened), new Set([`${SERVICE}:443`]));
  }
});

test('only the workspace\'s own services have tools', async () => {
  const guest = new Guest({ scopes: [GMAIL], files: {} });
  const { result } = await guest.request('tools/list', {});
  const names = result.tools.map((t) => t.name).filter((n) => !n.startsWith('auth_'));
  assert.deepEqual(names.sort(), ['gmail_downloadAttachment', 'gmail_get', 'gmail_listLabels', 'gmail_search']);
  await guest.stop();
});

test('a stored login is used without signing in again', async () => {
  const { guest: first } = await signIn([CALENDAR], 3600_000);
  const guest = new Guest({ scopes: [CALENDAR], files: first.files });
  const reply = await guest.call('calendar_list');
  assert.match(reply.result.content[0].text, /refused by the test/);
  assert.deepEqual(new Set(guest.opened), new Set(['www.googleapis.com:443']));
  assert.deepEqual(guest.files, first.files);
  assert.equal(await guest.stop(), 0);
});

test('an unreachable renewal fails the call but keeps the login', async () => {
  const { guest: first } = await signIn([CALENDAR], 1000);
  const guest = new Guest({ scopes: [CALENDAR], files: first.files });
  for (let i = 0; i < 2; i++) {
    const { error } = await guest.call('calendar_list');
    assert.match(error.message, /could not be renewed right now/);
  }
  assert.deepEqual(new Set(guest.opened), new Set([`${SERVICE}:443`]));
  assert.deepEqual(guest.files, first.files);
  await guest.stop();
});

test('a guest without a login says so at once', async () => {
  const guest = new Guest({ scopes: [CALENDAR], files: {} });
  const { error } = await guest.call('calendar_list');
  assert.match(error.message, /run the login command again/);
  assert.deepEqual(guest.opened, []);
  await guest.stop();
});

test('the offline guard works', async () => {
  const guard = path.join(__dirname, 'offline.js');
  for (const code of [
    "require('node:net').connect(443, '192.0.2.1')",
    "require('node:https').get('https://www.googleapis.com')",
    "fetch('https://www.googleapis.com')",
  ]) {
    const child = spawn(process.execPath, ['--require', guard, '-e', code], { stdio: 'ignore' });
    assert.equal(await new Promise((resolve) => child.on('exit', resolve)), 99, code);
  }
  const server = http.createServer((_q, a) => a.end('ok')).listen(0, '127.0.0.1');
  await new Promise((resolve) => server.on('listening', resolve));
  const code = `require('node:http').get('http://127.0.0.1:${server.address().port}', (r) => process.exit(7))`;
  for (const [port, status] of [[server.address().port, 7], [1, 99]]) {
    const env = { ...process.env, OAUTH_CALLBACK_PORT: String(port) };
    const child = spawn(process.execPath, ['--require', guard, '-e', code], { stdio: 'ignore', env });
    assert.equal(await new Promise((resolve) => child.on('exit', resolve)), status);
  }
  server.close();
});

function writeBoundaryShiftPreload(dir) {
  const file = path.join(dir, 'boundary-shift.js');
  // AuthManager checks Date.now() while OAuth2Client checks new Date().getTime().
  fs.writeFileSync(
    file,
    "'use strict';\nconst baseGetTime = Date.prototype.getTime;\nDate.prototype.getTime = function () { return baseGetTime.call(this) + 3_600_000; };\n",
  );
  return file;
}

function writeFetchStubPreload(dir, mode) {
  const file = path.join(dir, `fetch-stub-${mode}.js`);
  const counterFile = path.join(dir, `fetch-count-${mode}`);
  fs.writeFileSync(counterFile, '0');
  const script = `'use strict';
const fs = require('node:fs');
const origFetch = globalThis.fetch;
const counterFile = ${JSON.stringify(counterFile)};
const mode = ${JSON.stringify(mode)};
globalThis.fetch = async (input, init) => {
  const url = String(input?.url ?? input);
  if (url !== 'https://${SERVICE}/refreshToken') return origFetch(input, init);
  const count = Number(fs.readFileSync(counterFile, 'utf8')) + 1;
  fs.writeFileSync(counterFile, String(count));
  if (mode === '200') {
    return new Response(JSON.stringify({
      access_token: 'access-renewed',
      expiry_date: Date.now() + 7_200_000,
      token_type: 'Bearer',
      scope: ${JSON.stringify(CALENDAR)},
    }), { status: 200, headers: { 'content-type': 'application/json' } });
  }
  if (mode === '400') {
    return new Response(JSON.stringify({ error: 'invalid_grant' }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    });
  }
  if (mode === '400-invalid-request') {
    return new Response(JSON.stringify({ error: 'invalid_request' }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    });
  }
  return new Response('temporary outage', { status: 500 });
};
`;
  fs.writeFileSync(file, script);
  return { file, counterFile };
}

test('boundary race renews through extension service and never oauth2.googleapis.com', async () => {
  const dir = makeTempDir();
  const shift = writeBoundaryShiftPreload(dir);
  const { guest: first } = await signIn([CALENDAR], 3_600_000);
  const guest = new Guest({ scopes: [CALENDAR], files: first.files }, undefined, { extraRequires: [shift] });
  const reply = await guest.call('calendar_list');
  assert.equal(reply.error?.code, -32001);
  assert.match(reply.error.message, /could not be renewed right now/);
  assert.deepEqual(new Set(guest.opened), new Set([`${SERVICE}:443`]));
  assert.deepEqual(guest.files, first.files);
  await guest.stop();
});

test('boundary race 200 renewal persists updated token before reply and calls Google API', async () => {
  const dir = makeTempDir();
  const shift = writeBoundaryShiftPreload(dir);
  const stub = writeFetchStubPreload(dir, '200');
  const { guest: first } = await signIn([CALENDAR], 3_600_000);
  const guest = new Guest({ scopes: [CALENDAR], files: first.files }, undefined, { extraRequires: [shift, stub.file] });
  const reply = await guest.call('calendar_list');
  assert.match(reply.result.content[0].text, /refused by the test/);
  assert.deepEqual(new Set(guest.opened), new Set(['www.googleapis.com:443']));
  assert.notEqual(guest.files.token, first.files.token);
  assert.equal(Number(fs.readFileSync(stub.counterFile, 'utf8')), 1);
  await guest.stop();
});

test('boundary race 400 renewal clears stored token and fails with refused login', async () => {
  const dir = makeTempDir();
  const shift = writeBoundaryShiftPreload(dir);
  const stub = writeFetchStubPreload(dir, '400');
  const { guest: first } = await signIn([CALENDAR], 3_600_000);
  const guest = new Guest({ scopes: [CALENDAR], files: first.files }, undefined, { extraRequires: [shift, stub.file] });
  const reply = await guest.call('calendar_list');
  assert.equal(reply.error?.code, -32001);
  assert.match(reply.error.message, /Google refused this login; run the login command again/);
  assert.equal(guest.files.token, null);
  assert.deepEqual(guest.opened, []);
  assert.equal(Number(fs.readFileSync(stub.counterFile, 'utf8')), 1);
  await guest.stop();
});

test('boundary race 500 renewal fails once without retries and preserves login', async () => {
  const dir = makeTempDir();
  const shift = writeBoundaryShiftPreload(dir);
  const stub = writeFetchStubPreload(dir, '500');
  const { guest: first } = await signIn([CALENDAR], 3_600_000);
  const guest = new Guest({ scopes: [CALENDAR], files: first.files }, undefined, { extraRequires: [shift, stub.file] });
  const reply = await guest.call('calendar_list');
  assert.equal(reply.error?.code, -32001);
  assert.match(reply.error.message, /could not be renewed right now \(500\)/);
  assert.equal(guest.files.token, first.files.token);
  assert.equal(Number(fs.readFileSync(stub.counterFile, 'utf8')), 1);
  await guest.stop();
});

test('boundary race non-invalid_grant 400 preserves login and returns temporary renewal error', async () => {
  const dir = makeTempDir();
  const shift = writeBoundaryShiftPreload(dir);
  const stub = writeFetchStubPreload(dir, '400-invalid-request');
  const { guest: first } = await signIn([CALENDAR], 3_600_000);
  const guest = new Guest({ scopes: [CALENDAR], files: first.files }, undefined, { extraRequires: [shift, stub.file] });
  const reply = await guest.call('calendar_list');
  assert.equal(reply.error?.code, -32001);
  assert.match(reply.error.message, /could not be renewed right now \(400\)/);
  assert.equal(guest.files.token, first.files.token);
  assert.equal(Number(fs.readFileSync(stub.counterFile, 'utf8')), 1);
  await guest.stop();
});

test('boundary race 200 renewal with missing saved ack fails closed with -32001', async () => {
  const dir = makeTempDir();
  const shift = writeBoundaryShiftPreload(dir);
  const stub = writeFetchStubPreload(dir, '200');
  const { guest: first } = await signIn([CALENDAR], 3_600_000);
  const guest = new Guest(
    { scopes: [CALENDAR], files: first.files },
    undefined,
    {
      extraRequires: [shift, stub.file],
      env: { WSMCP_TOKEN_SAVE_TIMEOUT_MS: '150' },
      onSave(save, _id, ack) {
        if (save.name === 'token') return; // Intentionally withhold saved acknowledgment.
        ack();
      },
    },
  );
  const reply = await guest.call('calendar_list');
  assert.equal(reply.error?.code, -32001);
  assert.match(reply.error.message, /the renewed login could not be saved; try again later/);
  assert.equal(reply.result, undefined);
  await guest.stop();
});

test('cancellation while 200 renewal waits on saved ack replies -32800 and drops delayed reply', async () => {
  const dir = makeTempDir();
  const shift = writeBoundaryShiftPreload(dir);
  const stub = writeFetchStubPreload(dir, '200');
  const { guest: first } = await signIn([CALENDAR], 3_600_000);
  let releaseAck = null;
  let tokenSaveSeen;
  const saveArrived = new Promise((resolve) => { tokenSaveSeen = resolve; });
  const guest = new Guest(
    { scopes: [CALENDAR], files: first.files },
    undefined,
    {
      extraRequires: [shift, stub.file],
      env: { WSMCP_TOKEN_SAVE_TIMEOUT_MS: '4000' },
      onSave(save, _id, ack) {
        if (save.name === 'token') {
          releaseAck = ack;
          tokenSaveSeen();
          return;
        }
        ack();
      },
    },
  );
  const { id, reply } = await guest.startCall('calendar_list');
  await saveArrived;
  guest.cancel(id);
  const cancelledReply = await reply;
  assert.equal(cancelledReply.error?.code, -32800);
  assert.match(cancelledReply.error.message, /cancelled/);
  releaseAck();
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.equal(guest.replyLog.get(id)?.length, 1);
  await guest.stop();
});
