// Native mode: the unmodified server signs in, renews its login and calls
// Google itself. The guest has no network, so this file carries the server's
// TLS connections over the worker pipe as `relay` frames. TLS runs between the
// server and Google, and the controller chooses which hosts can be reached.
//
// Nothing here is a security boundary.
'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const childProcess = require('node:child_process');
const crypto = require('node:crypto');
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
const GOOGLE_TOKEN_URL = `https://${GOOGLE_TOKEN_HOST}${GOOGLE_TOKEN_PATH}`;
const MAX_REFRESH_BODY = 16384;
const TOKEN_SAVE_FLUSH_MS = 5000;
const MIN_CIPHERTEXT_MATCH_BYTES = 8;
const READ_SCOPES = {
  'https://www.googleapis.com/auth/calendar.readonly': 'calendar',
  'https://www.googleapis.com/auth/gmail.readonly': 'gmail',
};
const SERVICES = ['docs', 'drive', 'calendar', 'chat', 'gmail', 'people', 'slides', 'sheets', 'time', 'tasks'];
const NOT_SIGNED_IN = 'No browser available for authentication';

const connections = new Map();
const activeConnectionsByCall = new Map();
const saving = new Map();
const pendingTokenSaves = new Map();
const pendingCiphertexts = new Map();
const activeRefreshRequests = new Map();
const activeFetches = new Map();
const renewalContext = new AsyncLocalStorage();
const ALLOWED_REFRESH_KEYS = new Set(['grant_type', 'refresh_token', 'client_id', 'client_secret']);
const RAW_TOKEN_URL_RE = /^https:\/\/(oauth2\.googleapis\.com(?::443)?)\/token$/i;
const ORIG_CREATE_CIPHERIV = crypto.createCipheriv;
let nextConnection = 0;
let nextSave = 0;
let nextRenewalId = 0;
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

function extractStoredRefreshToken(base64Token) {
  if (typeof base64Token !== 'string' || !base64Token) return null;
  try {
    const decoded = Buffer.from(base64Token, 'base64').toString('utf8');
    if (!decoded.trim().startsWith('{')) return null;
    const parsed = JSON.parse(decoded);
    if (
      parsed !== null
      && typeof parsed === 'object'
      && !Array.isArray(parsed)
      && typeof parsed.refresh_token === 'string'
      && parsed.refresh_token
    ) {
      return parsed.refresh_token;
    }
  } catch {
    // Opaque ciphertext from upstream EncryptedFileTokenStorage.
  }
  return null;
}

function trackInMapSet(map, key, value) {
  if (key == null) return;
  let set = map.get(key);
  if (!set) {
    set = new Set();
    map.set(key, set);
  }
  set.add(value);
}

function untrackInMapSet(map, key, value) {
  if (key == null) return;
  const set = map.get(key);
  if (!set) return;
  set.delete(value);
  if (set.size === 0) map.delete(key);
}

function removeTracker(callId, tracker) {
  const list = pendingTokenSaves.get(callId);
  if (!list) return;
  const idx = list.indexOf(tracker);
  if (idx >= 0) list.splice(idx, 1);
  if (list.length === 0) pendingTokenSaves.delete(callId);
}

function registerTokenSaveTracker(callId, meta = {}) {
  if (callId == null) return null;
  let resolveDone;
  const done = new Promise((resolve) => { resolveDone = resolve; });
  const renewalId = meta.renewalId ?? ++nextRenewalId;
  const tracker = {
    callId,
    renewalId,
    accessToken: typeof meta.accessToken === 'string' ? meta.accessToken : null,
    initVersion: meta.initVersion ?? null,
    initToken: meta.initToken ?? null,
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
      pendingCiphertexts.delete(this.renewalId);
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

function settleSaveEntry(entry, error) {
  if (!entry || entry.settled) return;
  entry.settled = true;
  saving.delete(entry.id);
  if (entry.timer) {
    clearTimeout(entry.timer);
    entry.timer = null;
  }
  if (error) {
    entry.rollbackIfCurrent();
    if (entry.tracker && entry.tracker.saveId === entry.id && !entry.tracker.settled) {
      entry.tracker.settle({ ok: false, reason: entry.failReason || 'save_failed', error: error.message });
    }
    entry.reject(error);
    return;
  }
  entry.onCommitted();
  if (entry.tracker && entry.tracker.saveId === entry.id && !entry.tracker.settled) {
    entry.tracker.settle({ ok: true, saveId: entry.id });
  }
  entry.resolve();
}

function cancelCallWait(callId, reason = 'cancelled') {
  if (callId == null) return;
  const list = pendingTokenSaves.get(callId);
  if (list) {
    for (const tracker of [...list]) {
      tracker.settle({ ok: false, reason });
    }
    pendingTokenSaves.delete(callId);
  }
  for (const [rid, rec] of [...pendingCiphertexts.entries()]) {
    if (rec.callId === callId) pendingCiphertexts.delete(rid);
  }
  for (const entry of [...saving.values()]) {
    if (entry.callId === callId) {
      entry.failReason = reason;
      settleSaveEntry(entry, new Error(reason === 'cancelled' ? 'the MCP call was cancelled' : reason));
    }
  }
  const fetches = activeFetches.get(callId);
  if (fetches) {
    activeFetches.delete(callId);
    for (const ac of [...fetches]) {
      ac.abort(new Error('the MCP call was cancelled'));
    }
  }
  const reqs = activeRefreshRequests.get(callId);
  if (reqs) {
    activeRefreshRequests.delete(callId);
    for (const req of [...reqs]) {
      req.abortController?.abort(new Error('the MCP call was cancelled'));
      if (!req.destroyed) req.destroy(new Error('the MCP call was cancelled'));
    }
  }
  const conns = activeConnectionsByCall.get(callId);
  if (conns) {
    activeConnectionsByCall.delete(callId);
    for (const conn of [...conns]) {
      const err = new Error('the MCP call was cancelled');
      if (conn.tls && !conn.tls.destroyed) conn.tls.destroy(err);
      if (!conn.destroyed) conn.destroy(err);
    }
  }
}

function disconnectAll() {
  const allCallIds = new Set([
    ...pendingTokenSaves.keys(),
    ...activeRefreshRequests.keys(),
    ...activeFetches.keys(),
    ...activeConnectionsByCall.keys(),
  ]);
  for (const entry of saving.values()) {
    if (entry.callId != null) allCallIds.add(entry.callId);
  }
  for (const callId of allCallIds) {
    cancelCallWait(callId, 'transport_disconnected');
  }
  for (const entry of [...saving.values()]) {
    entry.failReason = 'transport_disconnected';
    settleSaveEntry(entry, new Error('worker transport disconnected'));
  }
  for (const conn of [...connections.values()]) {
    const err = new Error('worker transport disconnected');
    if (conn.tls && !conn.tls.destroyed) conn.tls.destroy(err);
    if (!conn.destroyed) conn.destroy(err);
  }
  connections.clear();
  activeConnectionsByCall.clear();
  saving.clear();
  pendingTokenSaves.clear();
  pendingCiphertexts.clear();
  activeRefreshRequests.clear();
  activeFetches.clear();
}

function recordCipherChunk(renewalId, callId, chunk) {
  if (chunk == null) return;
  const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
  if (buf.length < MIN_CIPHERTEXT_MATCH_BYTES) return;
  let rec = pendingCiphertexts.get(renewalId);
  if (!rec) {
    rec = { callId, chunks: [], strings: [] };
    pendingCiphertexts.set(renewalId, rec);
  }
  rec.chunks.push(Buffer.from(buf));
  rec.strings.push(buf.toString('hex'));
  rec.strings.push(buf.toString('base64'));
  rec.strings.push(buf.toString('utf8'));
}

function installCipherCorrelation(context) {
  crypto.createCipheriv = function wrappedCreateCipheriv(...args) {
    const cipher = ORIG_CREATE_CIPHERIV.apply(crypto, args);
    const origUpdate = cipher.update.bind(cipher);
    const origFinal = cipher.final.bind(cipher);
    let matchedTracker = null;

    const tryMatchPlaintext = (input) => {
      if (matchedTracker || pendingTokenSaves.size === 0 || input == null) return;
      const store = renewalContext.getStore();
      const callId = store?.callId ?? context()?.id ?? null;
      if (callId == null) return;
      const list = pendingTokenSaves.get(callId);
      if (!list || list.length === 0) return;
      const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input);
      if (store?.renewalId != null) {
        const direct = list.find((t) => t.renewalId === store.renewalId && !t.settled && t.saveId === null);
        if (direct) {
          matchedTracker = direct;
          return;
        }
      }
      const matches = list.filter(
        (t) => !t.settled && t.saveId === null && t.accessToken && text.includes(t.accessToken),
      );
      if (matches.length === 1) {
        matchedTracker = matches[0];
      }
    };

    const allOut = [];
    const recordOutput = (out, outEnc) => {
      if (out == null) return;
      const buf = Buffer.isBuffer(out) ? out : Buffer.from(String(out), outEnc || 'utf8');
      if (buf.length > 0) allOut.push(buf);
      if (!matchedTracker || matchedTracker.settled) return;
      recordCipherChunk(matchedTracker.renewalId, matchedTracker.callId, buf);
    };

    cipher.update = function update(data, inputEnc, outputEnc) {
      tryMatchPlaintext(data);
      const out = origUpdate(data, inputEnc, outputEnc);
      recordOutput(out, outputEnc);
      return out;
    };
    cipher.final = function final(outputEnc) {
      const out = origFinal(outputEnc);
      recordOutput(out, outputEnc);
      if (matchedTracker && !matchedTracker.settled && allOut.length > 1) {
        recordCipherChunk(matchedTracker.renewalId, matchedTracker.callId, Buffer.concat(allOut));
      }
      return out;
    };
    return cipher;
  };
}

function matchTrackerForTokenWrite(callId, rawData) {
  if (callId == null) return null;
  const list = pendingTokenSaves.get(callId);
  if (!list || list.length === 0) return null;
  const unbound = list.filter((t) => !t.settled && t.saveId === null);
  if (unbound.length === 0) return null;

  // 1. Explicit AsyncLocalStorage renewal context.
  const store = renewalContext.getStore();
  if (store && store.callId === callId && store.renewalId != null) {
    const direct = unbound.find((t) => t.renewalId === store.renewalId);
    if (direct) return direct;
  }

  // 2. Plaintext JSON payload matching exact access_token.
  const buf = Buffer.isBuffer(rawData) ? rawData : Buffer.from(rawData);
  const text = buf.toString('utf8');
  if (text.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === 'object' && typeof parsed.access_token === 'string' && parsed.access_token) {
        const tokenMatches = unbound.filter((t) => t.accessToken === parsed.access_token);
        if (tokenMatches.length === 1) return tokenMatches[0];
      }
    } catch {
      // Not plaintext JSON.
    }
  }

  // 3. Ciphertext produced by crypto.createCipheriv for a specific renewalId.
  const matchedByCipher = [];
  for (const tracker of unbound) {
    const rec = pendingCiphertexts.get(tracker.renewalId);
    if (!rec || rec.callId !== callId) continue;
    const hit = rec.chunks.some((c) => buf.includes(c))
      || rec.strings.some((s) => s.length >= MIN_CIPHERTEXT_MATCH_BYTES && text.includes(s));
    if (hit) matchedByCipher.push(tracker);
  }
  if (matchedByCipher.length === 1) return matchedByCipher[0];

  // Never fall back to FIFO ordering.
  return null;
}

/** One TCP connection, made by the controller. */
class Connection extends Duplex {
  constructor(host, port, callId = null) {
    super({ allowHalfOpen: false });
    this.id = ++nextConnection;
    this.callId = callId;
    connections.set(this.id, this);
    trackInMapSet(activeConnectionsByCall, this.callId, this);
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
    untrackInMapSet(activeConnectionsByCall, this.callId, this);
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
    untrackInMapSet(activeConnectionsByCall, connection.callId, connection);
    connection.push(null);
  } else {
    connections.delete(id);
    untrackInMapSet(activeConnectionsByCall, connection.callId, connection);
    // At once, so that no client picks this connection for its next request.
    connection.tls?.destroy(new Error(message.closed));
  }
}

function replaceNetwork(testCa, context) {
  const connect = tls.connect;
  tls.connect = (...args) => {
    const options = typeof args[0] === 'object' ? args[0] : null;
    if (!options) throw new Error('unsupported use of tls.connect');
    if (options.socket) return connect(...args);
    const callId = context?.()?.id ?? null;
    const socket = new Connection(options.host, Number(options.port), callId);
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
function replaceFiles(root, files, context, stateCtl) {
  const names = new Map([
    [path.join(root, '.gemini-cli-workspace-master-key'), 'key'],
    [path.join(root, 'gemini-cli-workspace-token.json'), 'token'],
  ]);
  const save = (name, data, tracker = null) => new Promise((resolve, reject) => {
    const prevValue = files[name];
    files[name] = data;
    if (name === 'token') stateCtl.bumpVersion();
    const id = ++nextSave;
    const callId = tracker?.callId ?? context()?.id ?? null;
    if (tracker) tracker.saveId = id;
    const entry = {
      id,
      name,
      newData: data,
      prevValue,
      callId,
      tracker,
      settled: false,
      committed: false,
      failReason: null,
      timer: null,
      resolve,
      reject,
      rollbackIfCurrent() {
        if (!this.committed && files[name] === data) {
          files[name] = prevValue;
        }
      },
      onCommitted() {
        this.committed = true;
        if (name === 'token') stateCtl.bumpCommitted();
      },
    };
    saving.set(id, entry);
    entry.timer = setTimeout(() => {
      entry.failReason = 'ack_timeout';
      settleSaveEntry(entry, new Error('credential persistence timed out'));
    }, tokenSaveTimeoutMs());
    entry.timer.unref?.();
    let sentOk = false;
    try {
      sentOk = send('control', id, { save: { name, data } }) !== false;
    } catch (error) {
      entry.failReason = 'send_failed';
      settleSaveEntry(entry, error instanceof Error ? error : new Error(String(error)));
      return;
    }
    if (!sentOk) {
      entry.failReason = 'send_failed';
      settleSaveEntry(entry, new Error('credential persistence frame failed to send'));
    }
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
  replace('writeFile', (name, data) => {
    const rawBuf = Buffer.isBuffer(data) ? data : Buffer.from(data);
    const callId = context()?.id ?? null;
    const tracker = name === 'token' ? matchTrackerForTokenWrite(callId, rawBuf) : null;
    return save(name, rawBuf.toString('base64'), tracker);
  });
  replace('unlink', (name) => {
    if (context()?.keepLogin) return;
    if (files[name] == null) throw missing();
    return save(name, null);
  });
  return {
    clearToken(expectedState = null) {
      if (context()?.keepLogin || files.token == null) return Promise.resolve({ skipped: true });
      if (
        expectedState
        && (stateCtl.getVersion() !== expectedState.version || files.token !== expectedState.token)
      ) {
        return Promise.resolve({ stale: true });
      }
      return save('token', null).then(() => ({ cleared: true }));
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
    const call = context();
    const callId = call?.id ?? null;
    const ac = new AbortController();
    trackInMapSet(activeFetches, callId, ac);
    const callerInit = args[1] && typeof args[1] === 'object' ? args[1] : undefined;
    const combinedSignal = callerInit?.signal
      ? (typeof AbortSignal.any === 'function' ? AbortSignal.any([ac.signal, callerInit.signal]) : ac.signal)
      : ac.signal;
    const nextArgs = callerInit
      ? [args[0], { ...callerInit, signal: combinedSignal }, ...args.slice(2)]
      : [args[0], { signal: combinedSignal }];
    let status = 503;
    try {
      const response = await request(...nextArgs);
      if (ac.signal.aborted || callerInit?.signal?.aborted) {
        throw ac.signal.reason || callerInit?.signal?.reason || new Error('the MCP call was cancelled');
      }
      if (response.ok) return response;
      if (response.status === 400) {
        const errText = await response.clone().text();
        if (isInvalidGrantBody(errText)) return response;
        status = 400;
      } else {
        status = response.status;
      }
    } catch (error) {
      if (ac.signal.aborted || callerInit?.signal?.aborted) {
        throw error instanceof Error ? error : new Error('the MCP call was cancelled');
      }
      // Not reachable.
    } finally {
      untrackInMapSet(activeFetches, callId, ac);
    }
    const reason = `the login could not be renewed right now (${status}); try again later`;
    if (call) call.keepLogin = true;
    failCall(reason);
    throw new Error(reason);
  };
}

function hostMatches(value) {
  if (typeof value !== 'string') return false;
  const lower = value.toLowerCase();
  return lower === GOOGLE_TOKEN_HOST || lower === `${GOOGLE_TOKEN_HOST}:443`;
}

function hostnameMatches(value) {
  return typeof value === 'string' && value.toLowerCase() === GOOGLE_TOKEN_HOST;
}

function portMatches(value) {
  return value == null || value === '' || String(value) === '443';
}

function protocolMatches(value) {
  return value == null || value === 'https:';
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
  if (options.socketPath != null && options.socketPath !== '') return null;

  if (options.headers && typeof options.headers === 'object') {
    for (const [k, v] of Object.entries(options.headers)) {
      if (k.toLowerCase() === 'host' && !hostMatches(Array.isArray(v) ? v[0] : v)) return null;
    }
  }

  if (rawUrlStr !== null) {
    if (rawUrlStr.includes('?') || rawUrlStr.includes('#') || rawUrlStr.includes('@')) return null;
    if (!RAW_TOKEN_URL_RE.test(rawUrlStr)) return null;
    if (options.path !== undefined && options.path !== GOOGLE_TOKEN_PATH) return null;
    if (!protocolMatches(options.protocol)) return null;
    if (options.hostname !== undefined && !hostnameMatches(options.hostname)) return null;
    if (options.host !== undefined && !hostMatches(options.host)) return null;
    if (!portMatches(options.port)) return null;
    return { callback };
  }

  if (url !== null) {
    if (url.protocol !== 'https:') return null;
    if (url.username !== '' || url.password !== '') return null;
    if (url.search !== '' || url.hash !== '' || url.href.includes('?') || url.href.includes('#')) return null;
    if (!hostnameMatches(url.hostname)) return null;
    if (!portMatches(url.port)) return null;
    if (url.pathname !== GOOGLE_TOKEN_PATH) return null;
    if (url.href !== GOOGLE_TOKEN_URL) return null;
    if (options.path !== undefined && options.path !== GOOGLE_TOKEN_PATH) return null;
    if (!protocolMatches(options.protocol)) return null;
    if (options.hostname !== undefined && !hostnameMatches(options.hostname)) return null;
    if (options.host !== undefined && !hostMatches(options.host)) return null;
    if (!portMatches(options.port)) return null;
    return { callback };
  }

  if (!protocolMatches(options.protocol)) return null;
  if (options.hostname == null && options.host == null) return null;
  if (options.hostname != null && !hostnameMatches(options.hostname)) return null;
  if (options.host != null && !hostMatches(options.host)) return null;
  if (!portMatches(options.port)) return null;
  if (typeof options.path !== 'string' || options.path !== GOOGLE_TOKEN_PATH) return null;
  return { callback };
}

function parseRefreshBodyStrict(rawBody) {
  if (typeof rawBody !== 'string' || !rawBody) return null;
  for (const part of rawBody.split('&')) {
    if (!part) return null;
    const eq = part.indexOf('=');
    if (eq <= 0) return null;
    const rawKey = part.slice(0, eq);
    const rawVal = part.slice(eq + 1);
    try {
      decodeURIComponent(rawKey.replace(/\+/g, ' '));
      decodeURIComponent(rawVal.replace(/\+/g, ' '));
    } catch {
      return null;
    }
  }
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
  constructor(failCall, clearToken, context, isCallOpen, stateCtl) {
    super({ autoDestroy: false });
    this.failCall = failCall;
    this.clearToken = clearToken;
    this.call = context();
    this.callId = this.call?.id ?? null;
    this.isCallOpen = isCallOpen;
    this.stateCtl = stateCtl;
    this.initVersion = stateCtl.getVersion();
    this.initToken = stateCtl.getToken();
    this.initRefreshToken = extractStoredRefreshToken(this.initToken);
    this.abortController = new AbortController();
    this.tracker = null;
    this.chunks = [];
    this.bytes = 0;
    trackInMapSet(activeRefreshRequests, this.callId, this);
    this.once('close', () => untrackInMapSet(activeRefreshRequests, this.callId, this));
    this.once('error', () => untrackInMapSet(activeRefreshRequests, this.callId, this));
  }

  isCallStillOpen() {
    return this.callId != null && this.isCallOpen(this.callId);
  }

  isStateCurrent() {
    return (
      this.isCallStillOpen()
      && this.stateCtl.getToken() != null
      && this.stateCtl.getVersion() === this.initVersion
      && this.stateCtl.getToken() === this.initToken
    );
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

  _destroy(error, done) {
    this.abortController.abort(error || new Error('the MCP call was cancelled'));
    untrackInMapSet(activeRefreshRequests, this.callId, this);
    if (this.tracker && !this.tracker.settled && this.tracker.saveId === null) {
      this.tracker.settle({ ok: false, reason: 'cancelled' });
    }
    done(error);
  }

  _final(done) {
    done();
    this.execute()
      .catch((error) => {
        if (!this.destroyed) this.destroy(error instanceof Error ? error : new Error(String(error)));
      })
      .finally(() => untrackInMapSet(activeRefreshRequests, this.callId, this));
  }

  async execute() {
    if (this.destroyed) return;
    if (!this.isStateCurrent()) {
      this.destroy(new Error('no active renewal state'));
      return;
    }
    const refreshToken = parseRefreshBodyStrict(Buffer.concat(this.chunks, this.bytes).toString('utf8'));
    if (!refreshToken) {
      this.destroy(new Error('this host is not allowed'));
      return;
    }
    if (this.initRefreshToken !== null && refreshToken !== this.initRefreshToken) {
      this.destroy(new Error('no active renewal state'));
      return;
    }
    let response;
    try {
      response = await globalThis.fetch(REFRESH_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token: refreshToken }),
        signal: this.abortController.signal,
      });
    } catch (error) {
      if (this.destroyed || this.abortController.signal.aborted) return;
      if (!this.isCallStillOpen()) {
        this.destroy(new Error('no active renewal state'));
        return;
      }
      this.respond(400, JSON.stringify({ error: error instanceof Error ? error.message : 'temporary renewal failure' }));
      return;
    }
    if (this.destroyed || this.abortController.signal.aborted) return;
    if (!this.isStateCurrent()) {
      this.destroy(new Error('stale renewal state'));
      return;
    }
    if (response.ok) {
      const text = await response.text();
      if (this.destroyed || this.abortController.signal.aborted) return;
      if (!this.isStateCurrent()) {
        this.destroy(new Error('stale renewal state'));
        return;
      }
      let tracker = null;
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === 'object' && typeof parsed.access_token === 'string' && parsed.access_token) {
          tracker = registerTokenSaveTracker(this.callId, {
            accessToken: parsed.access_token,
            initVersion: this.initVersion,
            initToken: this.initToken,
          });
          this.tracker = tracker;
        }
      } catch {
        // Leave invalid JSON to the caller.
      }
      if (tracker) {
        renewalContext.run(
          { renewalId: tracker.renewalId, callId: this.callId },
          () => this.respond(response.status, text),
        );
      } else {
        this.respond(response.status, text);
      }
      return;
    }
    if (response.status === 400) {
      const errText = await response.text();
      if (this.destroyed || this.abortController.signal.aborted) return;
      if (!this.isStateCurrent()) {
        if (this.call) this.call.keepLogin = true;
        this.destroy(new Error('stale renewal state'));
        return;
      }
      if (isInvalidGrantBody(errText)) {
        let cleared;
        try {
          cleared = await this.clearToken({ version: this.initVersion, token: this.initToken });
        } catch {
          if (this.destroyed || this.abortController.signal.aborted) return;
          if (!this.isCallStillOpen()) {
            this.destroy(new Error('no active renewal state'));
            return;
          }
          const reason = 'the login state could not be updated; try again later';
          if (this.call) this.call.keepLogin = true;
          this.failCall(reason);
          this.respond(400, JSON.stringify({ error: reason }));
          return;
        }
        if (this.destroyed || this.abortController.signal.aborted) return;
        if (cleared?.stale) {
          if (this.call) this.call.keepLogin = true;
          this.destroy(new Error('stale renewal state'));
          return;
        }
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
function redirectTokenRefresh(failCall, clearToken, context, isCallOpen, stateCtl) {
  const originalRequest = https.request;
  https.request = (...args) => {
    const matched = matchTokenRefreshRequest(args);
    if (!matched) return originalRequest.apply(https, args);
    const request = new TokenRefreshRequest(failCall, clearToken, context, isCallOpen, stateCtl);
    if (matched.callback) request.once('response', matched.callback);
    return request;
  };
}

/** Called before the server is loaded. */
function prepare(adapter, init, frames) {
  send = frames.send;
  disconnectAll();
  chunkBytes = Math.min(16384, Math.floor((init.max_frame - 256) / 4) * 3);
  const { scopes, files, port, test_ca: testCa } = init.native;
  let credentialVersion = files.token != null ? 1 : 0;
  let committedGeneration = files.token != null ? 1 : 0;
  const stateCtl = {
    getVersion: () => credentialVersion,
    getCommitted: () => committedGeneration,
    getToken: () => files.token,
    bumpVersion: () => { credentialVersion += 1; },
    bumpCommitted: () => { committedGeneration += 1; },
  };
  const isCallOpen = frames.isCallOpen || ((id) => frames.context()?.id === id);
  replaceNetwork(testCa, frames.context);
  installCipherCorrelation(frames.context);
  const { clearToken } = replaceFiles(path.resolve(path.dirname(adapter), '..', '..'), files, frames.context, stateCtl);
  if (!port) {
    keepLoginWhenUnreachable(frames.failCall, frames.context);
    redirectTokenRefresh(frames.failCall, clearToken, frames.context, isCallOpen, stateCtl);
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
    saved(id, payload) {
      const entry = saving.get(id);
      if (!entry || entry.settled) return;
      const isErr = Boolean(payload && (payload.ok === false || payload.error != null));
      if (isErr) {
        entry.failReason = 'save_failed';
        settleSaveEntry(entry, new Error(String(payload.error || 'save rejected')));
        return;
      }
      settleSaveEntry(entry, null);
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
    disconnect: disconnectAll,
    debugState() {
      return {
        connections: connections.size,
        activeConnectionsByCall: activeConnectionsByCall.size,
        saving: saving.size,
        pendingTokenSaves: pendingTokenSaves.size,
        pendingCiphertexts: pendingCiphertexts.size,
        activeRefreshRequests: activeRefreshRequests.size,
        activeFetches: activeFetches.size,
      };
    },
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
