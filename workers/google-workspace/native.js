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
let pendingTokenSave = null;
let nextConnection = 0;
let nextSave = 0;
let send;
let chunkBytes;
let renewalActive = false;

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

function expectTokenSave(saveId) {
  if (pendingTokenSave) return pendingTokenSave;
  let finish;
  const done = new Promise((resolve) => {
    const timer = setTimeout(() => finish(), TOKEN_SAVE_FLUSH_MS);
    timer.unref?.();
    finish = () => {
      clearTimeout(timer);
      if (pendingTokenSave?.saveId === saveId) pendingTokenSave = null;
      resolve();
    };
  });
  pendingTokenSave = { saveId, done, finish };
  return pendingTokenSave;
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
    saving.set(id, { name, resolve });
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
 * was only out of reach for a moment. Only status 400 means that Google
 * refused the login. Otherwise let the failing call unwind while suppressing
 * the extension's cleanup of the saved login in that call only.
 */
function keepLoginWhenUnreachable(failCall, context) {
  const request = globalThis.fetch;
  globalThis.fetch = async (...args) => {
    if (!String(args[0]?.url ?? args[0]).endsWith('/refreshToken')) return request(...args);
    let status = 503;
    try {
      const response = await request(...args);
      if (response.ok || response.status === 400) return response;
      status = response.status;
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
  let url = null;
  let options = {};
  let callback = null;
  if (typeof args[0] === 'string' || args[0] instanceof URL) {
    try {
      url = args[0] instanceof URL ? args[0] : new URL(args[0]);
    } catch {
      return null;
    }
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
  const protocol = options.protocol || url?.protocol || 'https:';
  if (protocol !== 'https:') return null;
  const rawHost = options.hostname
    || (typeof options.host === 'string' ? options.host.split(':')[0] : '')
    || url?.hostname
    || '';
  if (rawHost.toLowerCase() !== GOOGLE_TOKEN_HOST) return null;
  const rawPort = options.port != null
    ? String(options.port)
    : (typeof options.host === 'string' && options.host.includes(':')
      ? options.host.slice(options.host.lastIndexOf(':') + 1)
      : (url?.port || '443'));
  if (rawPort !== '443') return null;
  const rawPath = options.path || (url ? url.pathname : '');
  // Reject query strings and path traversal: the pathname must be exactly the
  // token path with no normalization tricks.
  if (rawPath.includes('?') || rawPath.includes('#') || rawPath.includes('..')) return null;
  if (rawPath !== GOOGLE_TOKEN_PATH) return null;
  return { callback };
}

class TokenRefreshRequest extends Writable {
  constructor(failCall, clearToken) {
    super({ autoDestroy: false });
    this.failCall = failCall;
    this.clearToken = clearToken;
    this.chunks = [];
    this.bytes = 0;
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
    this.execute().catch((error) => {
      if (!this.destroyed) this.destroy(error instanceof Error ? error : new Error(String(error)));
    });
  }

  async execute() {
    if (this.destroyed) return;
    if (renewalActive) {
      this.destroy(new Error('token renewal already in progress'));
      return;
    }
    renewalActive = true;
    try {
      const params = new URLSearchParams(Buffer.concat(this.chunks, this.bytes).toString('utf8'));
      const refreshToken = params.get('refresh_token');
      const grantTypes = params.getAll('grant_type');
      if (
        grantTypes.length !== 1 ||
        grantTypes[0] !== 'refresh_token' ||
        !refreshToken
      ) {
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
        if (!this.destroyed) {
          this.respond(400, JSON.stringify({ error: error instanceof Error ? error.message : 'temporary renewal failure' }));
        }
        return;
      }
      if (this.destroyed) return;
      if (response.ok) {
        const text = await response.text();
        if (this.destroyed) return;
        let saveAcked = false;
        try {
          const parsed = JSON.parse(text);
          if (
            parsed && typeof parsed === 'object' && typeof parsed.access_token === 'string' && parsed.access_token
          ) {
            const saveId = ++nextSave;
            saving.set(saveId, { name: 'token', resolve: () => { saveAcked = true; } });
            send('control', saveId, { save: { name: 'token', data: parsed.access_token } });
            expectTokenSave(saveId);
            await pendingTokenSave?.done;
            if (!saveAcked) {
              // Save acknowledgment never arrived within the bounded window:
              // fail closed, do not reply with success.
              this.destroy(new Error('token save acknowledgment not received'));
              return;
            }
          }
        } catch {
          // Leave invalid JSON to the caller.
        }
        this.respond(response.status, text);
        return;
      }
      if (response.status === 400) {
        // Only clear credentials and fail once the save acknowledgment confirms
        // the token was deleted. Fail closed if the save is not acknowledged.
        await this.clearToken();
        if (this.destroyed) return;
        this.failCall('Google refused this login; run the login command again');
        this.respond(400, JSON.stringify({ error: NOT_SIGNED_IN }));
        return;
      }
      this.respond(400, JSON.stringify({ error: `unexpected renewal status ${response.status}` }));
    } finally {
      renewalActive = false;
    }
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
function redirectTokenRefresh(failCall, clearToken) {
  const originalRequest = https.request;
  https.request = (...args) => {
    const matched = matchTokenRefreshRequest(args);
    if (!matched) return originalRequest.apply(https, args);
    const request = new TokenRefreshRequest(failCall, clearToken);
    if (matched.callback) request.once('response', matched.callback);
    return request;
  };
}

/** Called before the server is loaded. */
function prepare(adapter, init, frames) {
  send = frames.send;
  pendingTokenSave = null;
  chunkBytes = Math.min(16384, Math.floor((init.max_frame - 256) / 4) * 3);
  const { scopes, files, port, test_ca: testCa } = init.native;
  replaceNetwork(testCa);
  const { clearToken } = replaceFiles(path.resolve(path.dirname(adapter), '..', '..'), files, frames.context);
  if (!port) {
    keepLoginWhenUnreachable(frames.failCall, frames.context);
    redirectTokenRefresh(frames.failCall, clearToken);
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
      if (entry.name === 'token' && pendingTokenSave && pendingTokenSave.saveId === id) {
        pendingTokenSave.finish();
      }
    },
    flush() {
      return pendingTokenSave?.done ?? null;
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
