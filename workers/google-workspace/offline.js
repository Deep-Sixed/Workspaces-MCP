// Loaded into the guest by the tests. Any attempt to use a real network ends
// it, so that a test can never reach Google, even on a machine that could.
// Loopback is not safe by itself, because a proxy can listen there. Only the
// port of the server's own sign-in listener is allowed.
'use strict';

const dns = require('node:dns');
const fs = require('node:fs');
const net = require('node:net');

function refuse(what) {
  fs.writeSync(2, `tests must stay offline: ${what}\n`);
  process.exit(99);
}

const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const [options] = net._normalizeArgs(Array.isArray(args[0]) ? args[0] : args);
  const allowed = options.host === '127.0.0.1' && String(options.port) === process.env.OAUTH_CALLBACK_PORT;
  if (!allowed) refuse(`connection to ${options.host}:${options.port}`);
  return connect.apply(this, args);
};
const lookup = dns.lookup;
dns.lookup = (name, ...rest) => (name === '127.0.0.1' ? lookup(name, ...rest) : refuse(`lookup of ${name}`));
