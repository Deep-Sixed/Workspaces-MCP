// Drives the real server in native mode. The test plays the controller and
// refuses or answers its connections, so nothing here needs a network.
//   WORKSPACE_ADAPTER=<checkout>/workspace-server/dist/index.js node --test workers/google-workspace/*.test.js
'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const nodeTest = require('node:test');

const test = (name, run) => nodeTest(name, { timeout: 8000 }, run);
const CALENDAR = 'https://www.googleapis.com/auth/calendar.readonly';
const GMAIL = 'https://www.googleapis.com/auth/gmail.readonly';
const guests = [];
nodeTest.after(() => guests.forEach((guest) => guest.process.kill()));
const SERVICE = 'google-workspace-extension.geminicli.com';

class Guest {
  constructor(native, onOpen = () => 'refused by the test') {
    this.files = { ...native.files };
    this.opened = [];
    this.replies = new Map();
    this.next = 0;
    this.process = spawn(
      process.execPath,
      ['--require', path.join(__dirname, 'offline.js'), path.join(__dirname, 'shim.js')],
      // A proxy, if one is set, must make no difference.
      { stdio: ['pipe', 'pipe', 'inherit'], env: { ...process.env, HTTPS_PROXY: 'http://127.0.0.1:9', https_proxy: 'http://127.0.0.1:9' } },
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
      this.replies.get(id)(payload);
    } else if (payload.ready) {
      this.isReady();
    } else if (payload.login_url) {
      this.offer(payload.login_url);
    } else if (payload.save) {
      this.files[payload.save.name] = payload.save.data;
      this.write('control', id, { type: 'saved' });
    } else if (payload.open) {
      this.opened.push(`${payload.open.host}:${payload.open.port}`);
      this.write('relay', id, { closed: onOpen(payload.open) });
    }
  }

  write(channel, id, payload) {
    this.process.stdin.write(JSON.stringify({ channel, id, payload }) + '\n');
  }

  async request(method, params) {
    await this.ready;
    const id = ++this.next;
    const reply = new Promise((resolve) => this.replies.set(id, resolve));
    this.write('mcp', id, { jsonrpc: '2.0', id, method, params });
    return reply;
  }

  call(name, args = {}) {
    return this.request('tools/call', { name, arguments: args });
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
