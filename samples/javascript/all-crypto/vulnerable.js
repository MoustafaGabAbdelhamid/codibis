// Password storage with algorithms that can be broken.
const crypto = require("crypto");
const { createHash } = require("node:crypto");

function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}

function sessionToken(user) {
  return createHash("sha1").update(user + Date.now()).digest("hex");
}

function encrypt(text, key, iv) {
  return crypto.createCipheriv("des-cbc", key, iv).update(text);
}

function encryptBlock(text, key) {
  return crypto.createCipheriv("aes-256-ecb", key, null).update(text);
}

module.exports = { hashPassword, sessionToken, encrypt, encryptBlock };
