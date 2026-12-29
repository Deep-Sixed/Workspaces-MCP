// Native mode: the unmodified server signs in, renews its login and calls
// Google itself. The guest has no network, so this file carries the server's
// TLS connections over the worker pipe as `relay` frames. TLS runs between the
// server and Google, and the controller chooses which hosts can be reached.
//
// Nothing here is a security boundary.
'use strict';

const childProcess = require('node:child_process');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const path = require('node:path');
const { Duplex, Readable, Writable } = require('node:stream');
const tls = require('node:tls');

const CALLBACK_HOST = '127.0.0.1';
const SERVICE = 'google-workspace-extension.geminicli.com';
const REFRESH_URL = `https://${SERVICE}/refreshToken`;
const GOOGLE_TOKEN_HOST = 'oauth2.googleapis.com';
const GOOGLE_TOKEN_PATH = '/token';
const MAX_REFRESH_BODY = 16384;
const TOKEN_SAVE_FLUSH_MS = 5000;
const READ_SCOPES = {
  'https://www.googleapis.com/auth/calendar.readonly': 'calendar',
  'https://www.googleapis.com/auth/gmail.readonly': 'gmail',
};
const SERVICES = ['docs', 'drive', 'calendar', 'chat', 'gmail', 'people', 'slides', 'sheets', 'time', 'tasks'];
const NOT_SIGNED_IN = 'No browser available for authentication';

const connections = new Map();
const saving = new Map();
const pendingTokenSaves = new Map();
const activeRefreshRequests = new Map();
const ALLOWED_REFRESH_KEYS = new Set(['grant_type', 'refresh_token', 'client_id', 'client_secret']);
let nextConnection = 0;
let nextSave = 0;
let send;
let chunkBytes;

function tokenSaveTimeoutMs() {
  const raw = process.env.WSMCP_TOKEN_SAVE_TIMEOUT_MS;
  if (raw == null || raw === '') return TOKEN_SAVE_FLUSH_MS;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 50 || parsed > 30000) return TOKEN_SAVE_FLUSH_MS;
  return Math.floor(parsed);
}

function isInvalidGrantBody(text) {
  if (typeof text !== 'string' || !text.trim()) return false;
  try {
    const parsed = JSON.parse(text);
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.error === 'invalid_grant';
  } catch {
    return false;
  }
}

function removeTracker(callId, tracker) {
  const list = pendingTokenSaves.get(callId);
  if (!list) return;
  const idx = list.indexOf(tracker);
  if (idx >= 0) list.splice(idx, 1);
  if (list.length === 0) pendingTokenSaves.delete(callId);
}

function registerTokenSaveTracker(callId) {
  if (callId == null) return null;
  let resolveDone;
  const done = new Promise((resolve) => { resolveDone = resolve; });
  const tracker = {
    callId,
    saveId: null,
    settled: false,
    outcome: null,
    done,
    timer: null,
    settle(outcome) {
      if (this.settled) return;
      this.settled = true;
      this.outcome = outcome;
      if (this.timer) {
        clearTimeout(this.timer);
        this.timer = null;
      }
      resolveDone(outcome);
    },
  };
  tracker.timer = setTimeout(() => {
    tracker.settle({
      ok: false,
      reason: tracker.saveId == null ? 'unwritten_timeout' : 'ack_timeout',
    });
  }, tokenSaveTimeoutMs());
  tracker.timer.unref?.();
  let list = pendingTokenSaves.get(callId);
  if (!list) {
    list = [];
    pendingTokenSaves.set(callId, list);
  }
  list.push(tracker);
  return tracker;
}

function trackRefreshRequest(callId, req) {
  if (callId == null) return;
  let set = activeRefreshRequests.get(callId);
  if (!set) {
    set = new Set();
    activeRefreshRequests.set(callId, set);
  }
  set.add(req);
}

function untrackRefreshRequest(callId, req) {
  if (callId == null) return;
  const set = activeRefreshRequests.get(callId);
  if (!set) return;
  set.delete(req);
  if (set.size === 0) activeRefreshRequests.delete(callId);
}

function cancelCallWait(callId) {
  if (callId == null) return;
  const list = pendingTokenSaves.get(callId);
  if (list) {
    for (const tracker of [...list]) {
      tracker.settle({ ok: false, reason: 'cancelled' });
    }
    pendingTokenSaves.delete(callId);
  }
  const reqs = activeRefreshRequests.get(callId);
  if (reqs) {
    activeRefreshRequests.delete(callId);
    for (const req of [...reqs]) {
      if (!req.destroyed) req.destroy(new Error('the MCP call was cancelled'));
    }
  }
}

/** One TCP connection, made by the controller. */
class Connection extends Duplex {
  constructor(host, port) {
    super({ allowHalfOpen: false });
    this.id = ++nextConnection;
    connections.set(this.id, this);
    send('relay', this.id, { open: { host, port } });
  }

  _read() {}

  _write(chunk, _encoding, done) {
    this.rest = chunk;
    this.done = done;
    this.next();
  }

  /** Send one piece, then wait until the controller has written it. */
  next() {
    if (!this.done) return;
    if (this.rest.length === 0) {
      const { done } = this;
      this.done = null;
      done();
      return;
    }
    if (!send('relay', this.id, { data: this.rest.subarray(0, chunkBytes).toString('base64') })) {
      const { done } = this;
      this.done = null;
      const error = new Error('relay frame is too large');
      this.destroy(error);
      done(error);
      return;
    }
    this.rest = this.rest.subarray(chunkBytes);
  }

  _destroy(error, done) {
    if (connections.delete(this.id)) send('relay', this.id, { close: {} });
    done(error);
  }

  // The parts of net.Socket that HTTP clients call.
  setKeepAlive() { return this; }
  setNoDelay() { return this; }
  setTimeout() { return this; }
  ref() { return this; }
  unref() { return this; }
}

function receive(id, message) {
  const connection = connections.get(id);
  if (!connection) return;
  if (message.data) {
    connection.push(Buffer.from(message.data, 'base64'));
  } else if (message.written) {
    connection.next();
  } else if (message.end) {
    connections.delete(id);
    connection.push(null);
  } else {
    connections.delete(id);
    // At once, so that no client picks this connection for its next request.
    connection.tls.destroy(new Error(message.closed));
  }
}

function replaceNetwork(testCa) {
  const connect = tls.connect;
  tls.connect = (...args) => {
    const options = typeof args[0] === 'object' ? args[0] : null;
    if (!options) throw new Error('unsupported use of tls.connect');
    if (options.socket) return connect(...args);
    const socket = new Connection(options.host, Number(options.port));
    const servername = options.servername || options.host;
    try {
      socket.tls = connect({ ...options, socket, servername, ...(testCa && { ca: testCa }) }, ...args.slice(1));
      return socket.tls;
    } catch (error) {
      socket.destroy();
      throw error;
    }
  };
}

/** The server keeps two files beside its code. Keep them on the host instead. */
function replaceFiles(root, files, context) {
  const names = new Map([
    [path.join(root, '.gemini-cli-workspace-master-key'), 'key'],
    [path.join(root, 'gemini-cli-workspace-token.json'), 'token'],
  ]);
  const save = (name, data) => new Promise((resolve) => {
    files[name] = data;
    const id = ++nextSave;
    const callId = context()?.id ?? null;
    if (name === 'token' && data !== null && callId != null) {
      const list = pendingTokenSaves.get(callId);
      if (list) {
        const unbound = list.find((t) => t.saveId === null && !t.settled);
        if (unbound) unbound.saveId = id;
      }
    }
    saving.set(id, { name, resolve, callId, saveId: id });
    send('control', id, { save: { name, data } });
  });
  const missing = () => Object.assign(new Error('no such file'), { code: 'ENOENT' });
  const replace = (method, ours) => {
    const original = fs.promises[method];
    fs.promises[method] = async (file, ...rest) => {
      const name = names.get(file);
      return name ? ours(name, ...rest) : original.call(fs.promises, file, ...rest);
    };
  };
  replace('readFile', (name, options) => {
    if (files[name] == null) throw missing();
    const data = Buffer.from(files[name], 'base64');
    const encoding = typeof options === 'string' ? options : options?.encoding;
    return encoding ? data.toString(encoding) : data;
  });
  replace('writeFile', (name, data) => save(name, Buffer.from(data).toString('base64')));
  replace('unlink', (name) => {
    if (context()?.keepLogin) return;
    if (files[name] == null) throw missing();
    return save(name, null);
  });
  return {
    clearToken() {
      if (context()?.keepLogin || files.token == null) return Promise.resolve();
      return save('token', null);
    },
  };
}

/**
 * The server deletes its login whenever a renewal fails, even if its service
 * was only out of reach for a moment. Only status 400 with {"error":"invalid_grant"}
 * means that Google refused the login. Otherwise let the failing call unwind while
 * suppressing the extension's cleanup of the saved login in that call only.
 */
function keepLoginWhenUnreachable(failCall, context) {
  const request = globalThis.fetch;
  globalThis.fetch = async (...args) => {
    if (!String(args[0]?.url ?? args[0]).endsWith('/refreshToken')) return request(...args);
    let status = 503;
    try {
      const response = await request(...args);
      if (response.ok) return response;
      if (response.status === 400) {
        const errText = await response.clone().text();
        if (isInvalidGrantBody(errText)) return response;
        status = 400;
      } else {
        status = response.status;
      }
    } catch {
      // Not reachable.
    }
    const reason = `the login could not be renewed right now (${status}); try again later`;
    const call = context();
    if (call) call.keepLogin = true;
    failCall(reason);
    throw new Error(reason);
  };
}

function matchTokenRefreshRequest(args) {
  let rawUrlStr = null;
  let url = null;
  let options = {};
  let callback = null;
  if (typeof args[0] === 'string') {
    rawUrlStr = args[0];
    if (typeof args[1] === 'function') {
      callback = args[1];
    } else {
      options = args[1] || {};
      if (typeof args[2] === 'function') callback = args[2];
    }
  } else if (args[0] instanceof URL) {
    url = args[0];
    if (typeof args[1] === 'function') {
      callback = args[1];
    } else {
      options = args[1] || {};
      if (typeof args[2] === 'function') callback = args[2];
    }
  } else if (args[0] && typeof args[0] === 'object') {
    options = args[0];
    if (typeof args[1] === 'function') callback = args[1];
  } else {
    return null;
  }

  const method = String(options.method || 'GET').toUpperCase();
  if (method !== 'POST') return null;
  if (options.auth != null && options.auth !== '') return null;

  let authorityHost = null;
  let urlPath = null;
  if (rawUrlStr !== null) {
    if (rawUrlStr.includes('?') || rawUrlStr.includes('#') || rawUrlStr.includes('@')) return null;
    const m = /^https:\/\/([^/?#@]+)(\/[^?#]*)?$/i.exec(rawUrlStr);
    if (!m) return null;
    authorityHost = m[1].toLowerCase();
    if (authorityHost !== GOOGLE_TOKEN_HOST && authorityHost !== `${GOOGLE_TOKEN_HOST}:443`) return null;
    urlPath = m[2] || '/';
  } else if (url !== null) {
    if (url.protocol !== 'https:') return null;
    if (url.username !== '' || url.password !== '') return null;
    if (url.href.includes('?') || url.href.includes('#')) return null;
    if (url.hostname.toLowerCase() !== GOOGLE_TOKEN_HOST) return null;
    if (url.port !== '' && url.port !== '443') return null;
    urlPath = url.pathname;
  }

  const protocol = options.protocol || (url ? url.protocol : 'https:');
  if (protocol !== 'https:') return null;

  if (options.hostname != null) {
    if (typeof options.hostname !== 'string' || options.hostname.toLowerCase() !== GOOGLE_TOKEN_HOST) return null;
  }
  if (options.host != null) {
    if (typeof options.host !== 'string') return null;
    const hostLower = options.host.toLowerCase();
    if (hostLower !== GOOGLE_TOKEN_HOST && hostLower !== `${GOOGLE_TOKEN_HOST}:443`) return null;
  }
  if (options.port != null && options.port !== '') {
    if (String(options.port) !== '443') return null;
  }
  if (authorityHost === null && options.hostname == null && options.host == null && url === null) return null;

  const effectivePath = options.path !== undefined ? options.path : urlPath;
  if (typeof effectivePath !== 'string' || effectivePath !== GOOGLE_TOKEN_PATH) return null;
  return { callback };
}

function parseRefreshBodyStrict(rawBody) {
  const params = new URLSearchParams(rawBody);
  for (const key of params.keys()) {
    if (!ALLOWED_REFRESH_KEYS.has(key)) return null;
  }
  const grantTypes = params.getAll('grant_type');
  if (grantTypes.length !== 1 || grantTypes[0] !== 'refresh_token') return null;
  const refreshTokens = params.getAll('refresh_token');
  if (refreshTokens.length !== 1 || !refreshTokens[0]) return null;
  if (params.getAll('client_id').length > 1) return null;
  if (params.getAll('client_secret').length > 1) return null;
  return refreshTokens[0];
}

class TokenRefreshRequest extends Writable {
  constructor(failCall, clearToken, context, isCallOpen, hasToken) {
    super({ autoDestroy: false });
    this.failCall = failCall;
    this.clearToken = clearToken;
    this.call = context();
    this.callId = this.call?.id ?? null;
    this.isCallOpen = isCallOpen;
    this.hasToken = hasToken;
    this.chunks = [];
    this.bytes = 0;
    trackRefreshRequest(this.callId, this);
    this.once('close', () => untrackRefreshRequest(this.callId, this));
    this.once('error', () => untrackRefreshRequest(this.callId, this));
  }

  isCallStillOpen() {
    return this.callId != null && this.isCallOpen(this.callId);
  }

  isActive() {
    return this.isCallStillOpen() && this.hasToken();
  }

  _write(chunk, _encoding, done) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    this.bytes += buf.length;
    if (this.bytes > MAX_REFRESH_BODY) {
      done(new Error('token refresh request is too large'));
      return;
    }
    this.chunks.push(buf);
    done();
  }

  _final(done) {
    done();
    this.execute()
      .catch((error) => {
        if (!this.destroyed) this.destroy(error instanceof Error ? error : new Error(String(error)));
      })
      .finally(() => untrackRefreshRequest(this.callId, this));
  }

  async execute() {
    if (this.destroyed) return;
    if (!this.isActive()) {
      this.destroy(new Error('no active renewal state'));
      return;
    }
    const refreshToken = parseRefreshBodyStrict(Buffer.concat(this.chunks, this.bytes).toString('utf8'));
    if (!refreshToken) {
      this.destroy(new Error('this host is not allowed'));
      return;
    }
    let response;
    try {
      response = await globalThis.fetch(REFRESH_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token: refreshToken }),
      });
    } catch (error) {
      if (this.destroyed) return;
      if (!this.isCallStillOpen()) {
        this.destroy(new Error('no active renewal state'));
        return;
      }
      this.respond(400, JSON.stringify({ error: error instanceof Error ? error.message : 'temporary renewal failure' }));
      return;
    }
    if (this.destroyed) return;
    if (!this.isActive()) {
      this.destroy(new Error('no active renewal state'));
      return;
    }
    if (response.ok) {
      const text = await response.text();
      if (this.destroyed) return;
      if (!this.isActive()) {
        this.destroy(new Error('no active renewal state'));
        return;
      }
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === 'object' && typeof parsed.access_token === 'string' && parsed.access_token) {
          registerTokenSaveTracker(this.callId);
        }
      } catch {
        // Leave invalid JSON to the caller.
      }
      this.respond(response.status, text);
      return;
    }
    if (response.status === 400) {
      const errText = await response.text();
      if (this.destroyed) return;
      if (!this.isActive()) {
        this.destroy(new Error('no active renewal state'));
        return;
      }
      if (isInvalidGrantBody(errText)) {
        await this.clearToken();
        if (this.destroyed) return;
        if (!this.isCallStillOpen()) {
          this.destroy(new Error('no active renewal state'));
          return;
        }
        this.failCall('Google refused this login; run the login command again');
        this.respond(400, JSON.stringify({ error: NOT_SIGNED_IN }));
        return;
      }
      const reason = 'the login could not be renewed right now (400); try again later';
      if (this.call) this.call.keepLogin = true;
      this.failCall(reason);
      this.respond(400, JSON.stringify({ error: reason }));
      return;
    }
    this.respond(400, JSON.stringify({ error: `unexpected renewal status ${response.status}` }));
  }

  respond(status, text) {
    if (this.destroyed) return;
    const response = Readable.from([Buffer.from(text)]);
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
    return this;
  }
}

/**
 * AuthManager uses strict `<` with Date.now() while google-auth-library uses
 * `<=` with new Date().getTime() at the same 5-minute threshold. If a token
 * crosses that boundary between the two checks, route the library's refresh
 * POST through the extension's /refreshToken service instead of the denied
 * oauth2.googleapis.com host.
 */
function redirectTokenRefresh(failCall, clearToken, context, isCallOpen, hasToken) {
  const originalRequest = https.request;
  https.request = (...args) => {
    const matched = matchTokenRefreshRequest(args);
    if (!matched) return originalRequest.apply(https, args);
    const request = new TokenRefreshRequest(failCall, clearToken, context, isCallOpen, hasToken);
    if (matched.callback) request.once('response', matched.callback);
    return request;
  };
}

/** Called before the server is loaded. */
function prepare(adapter, init, frames) {
  send = frames.send;
  saving.clear();
  for (const list of pendingTokenSaves.values()) {
    for (const t of [...list]) t.settle({ ok: false, reason: 'cancelled' });
  }
  pendingTokenSaves.clear();
  activeRefreshRequests.clear();
  chunkBytes = Math.min(16384, Math.floor((init.max_frame - 256) / 4) * 3);
  const { scopes, files, port, test_ca: testCa } = init.native;
  const isCallOpen = frames.isCallOpen || ((id) => frames.context()?.id === id);
  const hasToken = () => files.token != null;
  replaceNetwork(testCa);
  const { clearToken } = replaceFiles(path.resolve(path.dirname(adapter), '..', '..'), files, frames.context);
  if (!port) {
    keepLoginWhenUnreachable(frames.failCall, frames.context);
    redirectTokenRefresh(frames.failCall, clearToken, frames.context, isCallOpen, hasToken);
  }

  const wanted = new Set(scopes.map((scope) => {
    if (!READ_SCOPES[scope]) throw new Error('unsupported scope');
    return READ_SCOPES[scope];
  }));
  process.env.WORKSPACE_FEATURE_OVERRIDES = SERVICES
    .flatMap((s) => [`${s}.read:${wanted.has(s) ? 'on' : 'off'}`, ...(['people', 'time'].includes(s) ? [] : [`${s}.write:off`])])
    .join(',');
  process.env.GEMINI_CLI_WORKSPACE_FORCE_FILE_STORAGE = 'true';
  for (const name of ['BROWSER', 'CI', 'DEBIAN_FRONTEND']) delete process.env[name];
  if (port) {
    Object.assign(process.env, { DISPLAY: ':0', OAUTH_CALLBACK_HOST: CALLBACK_HOST, OAUTH_CALLBACK_PORT: String(port) });
    // The server opens a browser. The user's browser is outside, so ask for it.
    childProcess.execFile = (_command, [url]) => {
      send('control', 0, { login_url: url });
      const browser = new EventEmitter();
      setImmediate(() => browser.emit('exit', 0));
      return browser;
    };
  } else {
    process.env.CI = 'true'; // Without a login, fail at once.
  }
  return {
    receive,
    saved(id) {
      const entry = saving.get(id);
      if (!entry) return;
      saving.delete(id);
      entry.resolve();
      if (entry.name === 'token' && entry.callId != null) {
        const list = pendingTokenSaves.get(entry.callId);
        if (list) {
          const tracker = list.find((t) => t.saveId === id && !t.settled);
          if (tracker) tracker.settle({ ok: true, saveId: id });
        }
      }
    },
    flush(callId) {
      const list = pendingTokenSaves.get(callId);
      if (!list || list.length === 0) return null;
      const snapshot = [...list];
      if (snapshot.every((t) => t.settled)) {
        for (const t of snapshot) removeTracker(callId, t);
        const failed = snapshot.find((t) => !t.outcome?.ok)?.outcome;
        return failed ? Promise.resolve(failed) : null;
      }
      return Promise.all(snapshot.map((t) => t.done)).then((results) => {
        for (const t of snapshot) removeTracker(callId, t);
        return results.find((r) => !r.ok) || { ok: true };
      });
    },
    cancelWait: cancelCallWait,
    callback(query) {
      http.get({ host: CALLBACK_HOST, port, path: `/oauth2callback?${query}` }, (response) => response.resume())
        .on('error', (error) => frames.failCall(`the redirect was not accepted: ${error.message}`));
    },
    explain(text) {
      if (typeof text !== 'string') return null;
      if (text.includes(NOT_SIGNED_IN)) return 'Google refused this login; run the login command again';
      const temporary = /the login could not be renewed right now \(\d+\); try again later/.exec(text);
      return temporary ? temporary[0] : null;
    },
  };
}

module.exports = { prepare };
