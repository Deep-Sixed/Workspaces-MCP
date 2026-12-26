#!/usr/bin/env node
// Runs the unmodified Google Workspace MCP server behind the worker protocol
// in docs/worker-transport.md. It replaces the server's stdin, stdout, HTTPS
// client and keychain, then loads it in this same process, so that async
// context can tell which MCP call each Google request belongs to.
//
// Nothing here is a security boundary. The guest is untrusted, and the
// controller checks every operation this file asks for.
'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const childProcess = require('node:child_process');
const { EventEmitter } = require('node:events');
const https = require('node:https');
const { registerHooks } = require('node:module');
const path = require('node:path');
const { Readable, Writable } = require('node:stream');
const { pathToFileURL } = require('node:url');

const ADAPTER = process.env.WORKSPACE_ADAPTER || '/app/workspace-server/dist/index.js';
const INIT_ID = 'shim-init';
// Leaves room for the envelope around a result.
const ENVELOPE_BYTES = 256;

const calendar = '/calendar/v3';
const gmail = '/gmail/v1/users/me';
// [method, host, path, operation, names of the path parameters]
const ROUTES = [
  ['GET', 'www.googleapis.com', `${calendar}/users/me/calendarList`, 'calendar.calendarList.list', []],
  ['GET', 'www.googleapis.com', `${calendar}/calendars/([^/]+)/events`, 'calendar.events.list', ['calendarId']],
  ['GET', 'www.googleapis.com', `${calendar}/calendars/([^/]+)/events/([^/]+)`, 'calendar.events.get', ['calendarId', 'eventId']],
  ['POST', 'www.googleapis.com', `${calendar}/freeBusy`, 'calendar.freebusy.query', []],
  ['GET', 'gmail.googleapis.com', `${gmail}/messages`, 'gmail.messages.list', []],
  ['GET', 'gmail.googleapis.com', `${gmail}/messages/([^/]+)`, 'gmail.messages.get', ['id']],
  ['GET', 'gmail.googleapis.com', `${gmail}/labels`, 'gmail.labels.list', []],
].map(([method, host, pattern, operation, names]) => ({
  method, host, pattern: new RegExp(`^${pattern}$`), operation, names,
}));
const LIST_PARAMS = new Set(['eventTypes', 'labelIds']);

const stdin = process.stdin;
const stdout = process.stdout;
const currentCall = new AsyncLocalStorage();
const openCalls = new Set();
const pending = new Map();
let nextRequest = 0;
let lease;
let maxFrame;
let loginOnly = false;

function send(channel, id, payload) {
  const line = JSON.stringify({ channel, id, payload });
  if (Buffer.byteLength(line) > maxFrame) return false;
  stdout.write(line + '\n');
  return true;
}

function answer(id, outcome) {
  if (!openCalls.delete(id)) return; // Cancelled, and already answered.
  if (!send('mcp', id, { jsonrpc: '2.0', id, ...outcome })) {
    send('mcp', id, { jsonrpc: '2.0', id, error: { code: -32603, message: 'result is too large' } });
  }
}

/** Translate a Google URL into an operation name and parameters. */
function translate(method, url, body) {
  for (const route of ROUTES) {
    const match = method === route.method && url.host === route.host && route.pattern.exec(url.pathname);
    if (!match) continue;
    const params = body ? JSON.parse(body) : {};
    for (const key of new Set(url.searchParams.keys())) {
      params[key] = LIST_PARAMS.has(key) ? url.searchParams.getAll(key) : url.searchParams.get(key);
    }
    route.names.forEach((name, i) => { params[name] = decodeURIComponent(match[i + 1]); });
    return { operation: route.operation, params };
  }
  return null;
}

/** The part of http.ClientRequest that the server's HTTP client uses. */
class ProviderRequest extends Writable {
  constructor(url, method) {
    super({ autoDestroy: false }); // It must outlive its body to be answered.
    this.url = url;
    this.method = method;
    this.call = currentCall.getStore();
    this.chunks = [];
  }

  _write(chunk, _encoding, done) {
    this.chunks.push(chunk);
    done();
  }

  _final(done) {
    done();
    if (!openCalls.has(this.call)) {
      this.destroy(new Error('the MCP call has ended'));
      return;
    }
    let request = null;
    try {
      request = translate(this.method, this.url, Buffer.concat(this.chunks).toString());
    } catch {
      // Not a request this file understands.
    }
    if (!request) {
      process.nextTick(() => this.respond(403, { error: 'operation is not supported' }));
      return;
    }
    this.id = ++nextRequest;
    pending.set(this.id, this);
    if (!send('api_proxy', this.id, { call: this.call, lease, ...request })) {
      this.destroy(new Error('provider request is too large'));
    }
  }

  _destroy(error, done) {
    pending.delete(this.id);
    done(error);
  }

  respond(status, body) {
    pending.delete(this.id);
    if (this.destroyed) return;
    const response = Readable.from([Buffer.from(JSON.stringify(body))]);
    response.statusCode = status;
    response.statusMessage = '';
    response.rawHeaders = ['content-type', 'application/json'];
    response.headers = { 'content-type': 'application/json' };
    response.setTimeout = () => response;
    this.emit('response', response);
  }

  abort() {
    this.destroy(new Error('aborted'));
  }

  setTimeout() {
    return this; // The controller bounds every call.
  }
}

https.request = (url, options, onResponse) => {
  const request = new ProviderRequest(new URL(url), (options.method || 'GET').toUpperCase());
  if (onResponse) request.once('response', onResponse);
  return request;
};

// The server only uses this to refresh its login, which the guest never has.
// Without a network it would fail anyway, but tests may run with one.
globalThis.fetch = async () => {
  throw new Error('the guest has no network');
};

registerHooks({
  resolve(specifier, context, next) {
    if (specifier !== 'keytar') return next(specifier, context);
    const url = pathToFileURL(path.join(__dirname, 'keytar.js')).href;
    return { url, format: 'commonjs', shortCircuit: true };
  },
});

const adapterInput = Object.assign(new EventEmitter(), { pause() {}, resume() {} });
const adapterOutput = new Writable({
  decodeStrings: false,
  write(text, _encoding, done) {
    done();
    let message;
    try {
      message = JSON.parse(text);
    } catch {
      console.error('adapter wrote something other than JSON to stdout');
      return;
    }
    if (message.id === INIT_ID && message.result) {
      deliver({ jsonrpc: '2.0', method: 'notifications/initialized' });
      if (loginOnly) {
        const name = process.env.WORKSPACE_FEATURE_OVERRIDES.includes('calendar.read:off') ? 'gmail_listLabels' : 'calendar_list';
        deliver({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: {} } });
      } else {
        send('control', 0, { ready: 1 });
      }
    } else if (loginOnly) {
      if (message.id === 1) process.exit(1); // It answered without offering a login.
    } else if (typeof message.id === 'number' && !message.method) {
      const { result, error } = message;
      answer(message.id, error ? { error: { code: error.code, message: error.message } } : { result });
    }
  },
});
Object.defineProperty(process, 'stdin', { value: adapterInput });
Object.defineProperty(process, 'stdout', { value: adapterOutput });

function deliver(message) {
  adapterInput.emit('data', Buffer.from(JSON.stringify(message) + '\n'));
}

function cancel(id) {
  if (!openCalls.has(id)) return;
  answer(id, { error: { code: -32800, message: 'cancelled' } });
  for (const request of [...pending.values()]) {
    if (request.call === id) request.destroy(new Error('the MCP call was cancelled'));
  }
}

/**
 * Without a stored login, the server's first call opens a browser at the
 * extension's sign-in address. Hand that address to the controller, which
 * receives the redirect on this port of the host. No token comes back here.
 */
function offerLogin(init, off) {
  for (const name of ['calendar', 'gmail']) {
    if (!init.scopes.some((scope) => scope.endsWith(`/${name}.readonly`))) off.push(`${name}.read:off`);
  }
  // The server gives up at once where these say there is no browser.
  for (const name of ['BROWSER', 'CI', 'DEBIAN_FRONTEND']) delete process.env[name];
  Object.assign(process.env, {
    DISPLAY: ':0',
    OAUTH_CALLBACK_HOST: '127.0.0.1',
    OAUTH_CALLBACK_PORT: String(init.port),
  });
  require('./keytar.js').deletePassword(null, 'main-account');
  childProcess.execFile = (_command, args) => {
    send('control', 0, { login_url: args[0] });
    const browser = new EventEmitter();
    process.nextTick(() => browser.emit('exit', 0));
    return browser;
  };
}

function start(init) {
  if (init.protocol !== 1) throw new Error('unsupported worker protocol');
  loginOnly = init.type === 'login';
  lease = init.lease;
  maxFrame = init.max_frame - ENVELOPE_BYTES;
  // Read-only Calendar and Gmail. The controller enforces this as well.
  const off = ['docs', 'drive', 'chat', 'slides', 'sheets', 'tasks']
    .flatMap((s) => [`${s}.read:off`, `${s}.write:off`]);
  off.push('calendar.write:off', 'gmail.write:off', 'people.read:off', 'time.read:off');
  if (loginOnly) offerLogin(init, off);
  process.env.WORKSPACE_FEATURE_OVERRIDES = off.join(',');
  require(ADAPTER);
  const clientInfo = { name: 'workspaces-mcp', version: '1' };
  const params = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo };
  // The server starts listening in a later microtask.
  setImmediate(() => deliver({ jsonrpc: '2.0', id: INIT_ID, method: 'initialize', params }));
}

function receive({ channel, id, payload }) {
  if (channel === 'control') {
    if (payload.type === 'init' || payload.type === 'login') start(payload);
    else process.exit(0);
  } else if (channel === 'api_proxy') {
    pending.get(id)?.respond(payload.status, payload.body);
  } else if (payload.method === 'notifications/cancelled') {
    cancel(payload.params.requestId);
  } else {
    openCalls.add(id);
    currentCall.run(id, deliver, payload);
  }
}

// Split on newline bytes only. JSON strings may contain other separators.
let partial = [];
stdin.on('data', (chunk) => {
  let from = 0;
  for (let at; (at = chunk.indexOf(10, from)) >= 0; from = at + 1) {
    partial.push(chunk.subarray(from, at));
    const line = Buffer.concat(partial).toString();
    partial = [];
    receive(JSON.parse(line));
  }
  partial.push(chunk.subarray(from));
});
stdin.on('end', () => process.exit(0));
