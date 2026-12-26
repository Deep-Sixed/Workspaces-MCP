// Stands in for the operating system keychain. The server insists on a stored
// login before it makes a request, so it finds this placeholder. It is not a
// credential: the shim discards all request headers, and the controller adds
// the real authorization on the host.
'use strict';

const scope = ['calendar.readonly', 'gmail.readonly']
  .map((name) => `https://www.googleapis.com/auth/${name}`)
  .join(' ');
const token = { accessToken: 'placeholder', refreshToken: 'placeholder', tokenType: 'Bearer', scope };
const entries = new Map([
  ['main-account', JSON.stringify({ serverName: 'main-account', token, updatedAt: 0 })],
]);

module.exports = {
  getPassword: async (_service, account) => entries.get(account) ?? null,
  setPassword: async (_service, account, value) => void entries.set(account, value),
  deletePassword: async (_service, account) => entries.delete(account),
  findCredentials: async () => [...entries].map(([account, password]) => ({ account, password })),
};
