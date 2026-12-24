// Password storage with algorithms that hold.
const crypto = require("crypto");

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function sessionToken() {
  return crypto.randomBytes(32).toString("hex");
}

function encrypt(text, key, iv) {
  return crypto.createCipheriv("aes-256-gcm", key, iv).update(text);
}

module.exports = { hashPassword, sessionToken, encrypt };
