// Drives the real server through the shim. The test plays the controller.
//   WORKSPACE_ADAPTER=<checkout>/workspace-server/dist/index.js node --test workers/google-workspace/*.test.js
'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const path = require('node:path');
const nodeTest = require('node:test');
const manifest = require('../../manifests/google-workspace-0.0.8-089927e.json');

const { after, before } = nodeTest;
const test = (name, run) => nodeTest(name, { timeout: 8000 }, run);

const MAX_FRAME = 16384;
let guest;
let nextCall = 0;
let onRequest;
const replies = new Map();
const requests = [];

function write(channel, id, payload) {
  guest.stdin.write(JSON.stringify({ channel, id, payload }) + '\n');
}

function request(method, params) {
  const id = ++nextCall;
  const reply = new Promise((resolve) => replies.set(id, resolve));
  write('mcp', id, { jsonrpc: '2.0', id, method, params });
  return { id, reply };
}

const call = (name, args) => request('tools/call', { name, arguments: args });
const text = (reply) => reply.result.content[0].text;
const reset = (handler) => {
  requests.length = 0;
  onRequest = handler;
};
const until = async (check) => {
  while (!check()) await new Promise((resolve) => setTimeout(resolve, 5));
};

before(async () => {
  guest = spawn(process.execPath, ['--require', path.join(__dirname, 'offline.js'), path.join(__dirname, 'shim.js')], { stdio: ['pipe', 'pipe', 'inherit'] });
  let buffered = '';
  await new Promise((resolve) => {
    guest.stdout.on('data', (chunk) => {
      buffered += chunk;
      const lines = buffered.split('\n');
      buffered = lines.pop();
      for (const line of lines) {
        assert.ok(Buffer.byteLength(line) <= MAX_FRAME);
        const { channel, id, payload } = JSON.parse(line);
        if (channel === 'control') {
          assert.deepEqual(payload, { ready: 1 });
          resolve();
        } else if (channel === 'mcp') {
          assert.equal(payload.id, id);
          assert.ok(replies.has(id), `unexpected reply ${id}`);
          replies.get(id)(payload);
          replies.delete(id);
        } else {
          assert.equal(payload.lease, 'test-lease');
          requests.push({ id, ...payload });
          onRequest(id, payload);
        }
      }
    });
    write('control', 0, { type: 'init', protocol: 1, lease: 'test-lease', max_frame: MAX_FRAME });
  });
});

after(() => guest.kill());

const ok = (body) => (id) => write('api_proxy', id, { status: 200, body });

test('the reviewed manifest matches the server', async () => {
  const { result } = await request('tools/list', {}).reply;
  const served = new Map(result.tools.map((t) => [t.name, t]));
  for (const tool of manifest.tools) {
    const real = served.get(tool.name);
    assert.equal(real.description, tool.description);
    assert.deepEqual(real.inputSchema, tool.inputSchema);
  }
  const extra = [...served.keys()].filter((name) => !manifest.tools.some((t) => t.name === name));
  assert.deepEqual(extra.sort(), ['auth_clear', 'auth_refreshToken', 'gmail_downloadAttachment']);
});

test('every tool asks only for its manifest operations', async () => {
  const range = { timeMin: '2030-01-01T00:00:00Z', timeMax: '2030-01-02T00:00:00Z' };
  const cases = {
    calendar_list: [{}, {}],
    calendar_listEvents: [
      { calendarId: 'a/b@example.test', eventTypes: ['default', 'focusTime'], ...range },
      { calendarId: 'a/b@example.test', eventTypes: ['default', 'focusTime'], singleEvents: 'true', ...range },
    ],
    calendar_getEvent: [{ eventId: 'e 1' }, { calendarId: 'me@example.test', eventId: 'e 1' }],
    calendar_findFreeTime: [
      { attendees: ['me', 'you@example.test'], duration: 30, ...range },
      { items: [{ id: 'me@example.test' }, { id: 'you@example.test' }], ...range },
    ],
    gmail_search: [
      { query: 'is:unread\u2028x', maxResults: 2, labelIds: ['INBOX'] },
      { q: 'is:unread\u2028x', maxResults: '2', labelIds: ['INBOX'], includeSpamTrash: 'false' },
    ],
    gmail_get: [{ messageId: 'm1' }, { id: 'm1', format: 'full' }],
    gmail_listLabels: [{}, {}],
  };
  assert.deepEqual(Object.keys(cases), manifest.tools.map((t) => t.name));
  for (const tool of manifest.tools) {
    const [args, expected] = cases[tool.name];
    reset(ok({ items: [{ id: 'me@example.test', summary: 's', primary: true }], id: 'm1' }));
    const { id, reply } = call(tool.name, args);
    const answer = await reply;
    assert.ok(!/error/i.test(text(answer)), `${tool.name}: ${text(answer)}`);
    assert.ok(requests.length > 0 && requests.every((r) => r.call === id));
    for (const r of requests) assert.ok(tool.operations.includes(r.operation), r.operation);
    const last = requests.at(-1);
    assert.equal(last.operation, tool.operations.at(-1));
    const { fields, ...params } = last.params;
    assert.deepEqual(params, expected);
  }
});

test('overlapping calls keep their own requests and results', async () => {
  reset(() => {});
  const calls = ['one', 'two', 'three'].map((q) => ({ q, ...call('gmail_search', { query: q }) }));
  await until(() => requests.length === 3);
  for (const r of [...requests].reverse()) ok({ messages: [{ id: `for-${r.params.q}` }] })(r.id);
  for (const { q, id, reply } of calls) {
    assert.equal(requests.find((r) => r.params.q === q).call, id);
    assert.equal(JSON.parse(text(await reply)).messages[0].id, `for-${q}`);
  }
});

test('a cancelled call is answered at once and makes no further requests', async () => {
  reset(() => {});
  const { id, reply } = call('calendar_findFreeTime', {
    attendees: ['you@example.test'], duration: 30, timeMin: '2030-01-01T00:00:00Z', timeMax: '2030-01-02T00:00:00Z',
  });
  await until(() => requests.length === 1);
  write('mcp', id, { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: id } });
  assert.equal((await reply).error.code, -32800);
  ok({})(requests[0].id); // A late answer is ignored.
  await new Promise((resolve) => setTimeout(resolve, 1500)); // Longer than one client retry.
  assert.equal(requests.length, 1);
});

test('a refusal reaches the client as an error', async () => {
  reset((id) => write('api_proxy', id, { status: 403, body: { error: 'forbidden' } }));
  assert.match(text(await call('gmail_listLabels', {}).reply), /forbidden/);
  assert.equal(requests.length, 1);
});

test('unsupported requests never leave the guest', async () => {
  reset(() => {});
  const reply = await call('gmail_downloadAttachment', {
    messageId: 'm1', attachmentId: 'a1', localPath: '/tmp/x',
  }).reply;
  assert.match(text(reply), /error/i);
  const refresh = await call('auth_refreshToken', {}).reply;
  assert.match(JSON.stringify(refresh), /the guest has no network/);
  assert.equal(requests.length, 0);
});

test('an oversized result fails only its own call', async () => {
  reset(ok({ labels: [{ id: 'x', name: 'n'.repeat(MAX_FRAME) }] }));
  assert.equal((await call('gmail_listLabels', {}).reply).error.message, 'result is too large');
  reset(ok({ labels: [] }));
  assert.ok((await call('gmail_listLabels', {}).reply).result);
});

test('the guest exits when its input ends', async () => {
  const exited = new Promise((resolve) => guest.on('exit', resolve));
  guest.stdin.end();
  assert.equal(await exited, 0);
});
