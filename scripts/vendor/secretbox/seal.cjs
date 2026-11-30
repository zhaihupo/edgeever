// Encrypt a value for a GitHub Actions repository public key (libsodium sealed box).
// Uses vendored tweetnacl + blakejs so CI needs no npm install.
const Module = require('module');
const path = require('path');
const origResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...args) {
  if (request === 'tweetnacl') return path.join(__dirname, 'tweetnacl.js');
  if (request === 'blakejs/blake2b') return path.join(__dirname, 'blakejs', 'blake2b.js');
  return origResolve.call(this, request, ...args);
};
const sealedbox = require('./sealedbox.js');
const fs = require('fs');
const [, , valueB64, keyJsonPath, outPath] = process.argv;
const value = Buffer.from(valueB64, 'base64');
const key = JSON.parse(fs.readFileSync(keyJsonPath, 'utf8'));
const recipientPk = Uint8Array.from(Buffer.from(key.key, 'base64'));
const sealed = sealedbox.seal(value, recipientPk);
fs.writeFileSync(outPath, JSON.stringify({
  encrypted_value: Buffer.from(sealed).toString('base64'),
  key_id: key.key_id,
}));
