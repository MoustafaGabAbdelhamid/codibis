// Strong algorithms, and names that only sound weak.
const crypto = require("crypto");

function fingerprint(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function describe() {
  return "This shop no longer uses md5 or des-cbc.";
}

const md5Column = "legacy_md5";

module.exports = { fingerprint, describe, md5Column };
