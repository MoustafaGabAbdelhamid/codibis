// Downloads. The path can no longer leave the folder.
const express = require("express");
const fs = require("fs");
const path = require("path");
const { readFile } = require("fs/promises");

const app = express();
const UPLOADS = path.join(__dirname, "uploads");

app.get("/avatar", (req, res) => {
  fs.readFile("uploads/" + path.basename(req.query.name), (error, data) => res.end(data));
});

app.get("/invoice", async (req, res) => {
  const file = path.resolve(UPLOADS, req.params.file);
  if (!file.startsWith(UPLOADS + path.sep)) {
    return res.sendStatus(403);
  }
  res.json({ text: await readFile(file, "utf8") });
});

app.get("/download", (req, res) => {
  res.sendFile(req.query.file, { root: UPLOADS });
});

app.delete("/upload", (req, res) => {
  fs.unlinkSync(path.join(UPLOADS, path.basename(req.body.name)));
  res.sendStatus(204);
});
