#!/usr/bin/env node
// Runs the unmodified Google Workspace MCP server behind the worker protocol
// in docs/worker-transport.md. It replaces the server's stdin and stdout and
// loads it in this same process. In managed mode it also replaces the HTTPS
// client and keychain, and async context tells which MCP call each Google
// request belongs to. For native mode see native.js.
//
// Nothing here is a security boundary. The guest is untrusted, and the
// controller checks every operation this file asks for.
'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const { EventEmitter } = require('node:events');
const https = require('node:https');
const { registerHooks } = require('node:module');
const path = require('node:path');
const { Readable, Writable } = require('node:stream');
const { pathToFileURL } = require('node:url');
const { prepare } = require('./native.js');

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

// The server's HTTP client would send everything through a configured proxy.
for (const name of Object.keys(process.env)) {
  if (/^(https?|all|no|node_use_env)_proxy$/i.test(name)) delete process.env[name];
}

const stdin = process.stdin;
const stdout = process.stdout;
const currentCall = new AsyncLocalStorage();
const openCalls = new Set();
const waitingFlush = new Set();
const pending = new Map();
let nextRequest = 0;
let lease;
let maxFrame;
let native;

function send(channel, id, payload) {
  const line = JSON.stringify({ channel, id, payload });
  if (Buffer.byteLength(line) > maxFrame) return false;
  stdout.write(line + '\n');
  return true;
}

function deliverReply(id, outcome) {
  const reason = native?.explain(outcome.error?.message ?? outcome.result?.content?.[0]?.text);
  const reply = reason ? { error: { code: -32001, message: reason } } : outcome;
  if (!send('mcp', id, { jsonrpc: '2.0', id, ...reply })) {
    send('mcp', id, { jsonrpc: '2.0', id, error: { code: -32603, message: 'result is too large' } });
  }
}

function answer(id, outcome, immediate = false) {
  if (immediate) {
    if (!openCalls.delete(id)) return;
    waitingFlush.delete(id);
    native?.cancelWait?.(id);
    deliverReply(id, outcome);
    return;
  }
  if (!openCalls.has(id) || waitingFlush.has(id)) return;
  const waitSave = native?.flush?.(id) ?? null;
  if (!waitSave) {
    if (!openCalls.delete(id)) return;
    deliverReply(id, outcome);
    return;
  }
  waitingFlush.add(id);
  waitSave.then((res) => {
    waitingFlush.delete(id);
    if (!openCalls.delete(id)) return;
    if (res && res.ok === false) {
      deliverReply(id, {
        error: {
          code: res.reason === 'cancelled' ? -32800 : -32001,
          message: res.reason === 'cancelled' ? 'cancelled' : 'the renewed login could not be saved; try again later',
        },
      });
      return;
    }
    deliverReply(id, outcome);
  });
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
    this.call = currentCall.getStore()?.id;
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

/** Managed mode: turn the server's requests into operations for the controller. */
function replaceProvider() {
  https.request = (url, options, onResponse) => {
    if (typeof options === 'function') {
      onResponse = options;
      options = {};
    }
    const request = new ProviderRequest(new URL(url), (options?.method || 'GET').toUpperCase());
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
}

const adapterInput = Object.assign(new EventEmitter(), { pause() {}, resume() {} });
// Adapter writes can split a UTF-8 character or contain several replies.
let buffered = [];
let bytes = 0;
const adapterOutput = new Writable({
  write(chunk, _encoding, done) {
    let from = 0;
    for (;;) {
      const at = chunk.indexOf(10, from);
      const part = chunk.subarray(from, at < 0 ? chunk.length : at);
      bytes += part.length;
      if (bytes > Math.max(maxFrame * 4, 8 * 1024 * 1024)) {
        return done(new Error('adapter output exceeds buffer limit'));
      }
      if (part.length) buffered.push(part);
      if (at < 0) break;
      const line = Buffer.concat(buffered, bytes).toString('utf8');
      buffered = [];
      bytes = 0;
      if (line.trim()) adapterLine(line);
      from = at + 1;
    }
    done();
  },
});

function adapterLine(text) {
  let message;
  try {
    message = JSON.parse(text);
  } catch {
    console.error('adapter wrote something other than JSON to stdout');
    return;
  }
  if (message.id === INIT_ID && message.result) {
    deliver({ jsonrpc: '2.0', method: 'notifications/initialized' });
    send('control', 0, { ready: 1 });
  } else if (typeof message.id === 'number' && !message.method) {
    const { result, error } = message;
    answer(message.id, error ? { error: { code: error.code, message: error.message } } : { result });
  }
}
Object.defineProperty(process, 'stdin', { value: adapterInput });
Object.defineProperty(process, 'stdout', { value: adapterOutput });

function deliver(message) {
  adapterInput.emit('data', Buffer.from(JSON.stringify(message) + '\n'));
}

function cancel(id) {
  if (!openCalls.has(id)) return;
  native?.cancelWait?.(id);
  answer(id, { error: { code: -32800, message: 'cancelled' } }, true);
  for (const request of [...pending.values()]) {
    if (request.call === id) request.destroy(new Error('the MCP call was cancelled'));
  }
}

function start(init) {
  if (init.protocol !== 1) throw new Error('unsupported worker protocol');
  lease = init.lease;
  maxFrame = init.max_frame - ENVELOPE_BYTES;
  if (init.native) {
    const failCall = (message) => {
      const id = currentCall.getStore()?.id;
      const ids = id === undefined ? [...openCalls] : [id];
      for (const each of ids) answer(each, { error: { code: -32001, message } }, true);
    };
    const isCallOpen = (id) => openCalls.has(id) && !waitingFlush.has(id);
    native = prepare(ADAPTER, init, { send, failCall, context: () => currentCall.getStore(), isCallOpen });
    load();
    return;
  }
  replaceProvider();
  // Read-only Calendar and Gmail. The controller enforces this as well.
  const off = ['docs', 'drive', 'chat', 'slides', 'sheets', 'tasks']
    .flatMap((s) => [`${s}.read:off`, `${s}.write:off`]);
  off.push('calendar.write:off', 'gmail.write:off', 'people.read:off', 'time.read:off');
  process.env.WORKSPACE_FEATURE_OVERRIDES = off.join(',');
  load();
}

function load() {
  require(ADAPTER);
  const clientInfo = { name: 'workspaces-mcp', version: '1' };
  const params = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo };
  // The server starts listening in a later microtask.
  setImmediate(() => deliver({ jsonrpc: '2.0', id: INIT_ID, method: 'initialize', params }));
}

function receive({ channel, id, payload }) {
  if (channel === 'control') {
    if (payload.type === 'init') start(payload);
    else if (payload.type === 'saved') native.saved(id, payload);
    else if (payload.type === 'callback') native.callback(payload.query);
    else process.exit(0);
  } else if (channel === 'relay') {
    native.receive(id, payload);
  } else if (channel === 'api_proxy') {
    pending.get(id)?.respond(payload.status, payload.body);
  } else if (payload.method === 'notifications/cancelled') {
    cancel(payload.params.requestId);
  } else {
    openCalls.add(id);
    currentCall.run({ id }, deliver, payload);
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
stdin.on('end', () => {
  native?.disconnect?.();
  process.exit(0);
});
