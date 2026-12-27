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
const path = require('node:path');
const { Duplex } = require('node:stream');
const tls = require('node:tls');

const CALLBACK_HOST = '127.0.0.1';
const READ_SCOPES = {
  'https://www.googleapis.com/auth/calendar.readonly': 'calendar',
  'https://www.googleapis.com/auth/gmail.readonly': 'gmail',
};
const SERVICES = ['docs', 'drive', 'calendar', 'chat', 'gmail', 'people', 'slides', 'sheets', 'time', 'tasks'];
const NOT_SIGNED_IN = 'No browser available for authentication';

const connections = new Map();
const saving = new Map();
let nextConnection = 0;
let nextSave = 0;
let send;
let chunkBytes;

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
    saving.set(id, resolve);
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
    const call = context();
    if (call) call.keepLogin = true;
    failCall(`the login could not be renewed right now (${status}); try again later`);
    throw new Error('temporary renewal failure');
  };
}

/** Called before the server is loaded. */
function prepare(adapter, init, frames) {
  send = frames.send;
  chunkBytes = Math.min(16384, Math.floor((init.max_frame - 256) / 4) * 3);
  const { scopes, files, port, test_ca: testCa } = init.native;
  replaceNetwork(testCa);
  replaceFiles(path.resolve(path.dirname(adapter), '..', '..'), files, frames.context);
  if (!port) keepLoginWhenUnreachable(frames.failCall, frames.context);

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
      saving.get(id)?.();
      saving.delete(id);
    },
    callback(query) {
      http.get({ host: CALLBACK_HOST, port, path: `/oauth2callback?${query}` }, (response) => response.resume())
        .on('error', (error) => frames.failCall(`the redirect was not accepted: ${error.message}`));
    },
    explain(text) {
      return typeof text === 'string' && text.includes(NOT_SIGNED_IN)
        ? 'Google refused this login; run the login command again'
        : null;
    },
  };
}

module.exports = { prepare };
