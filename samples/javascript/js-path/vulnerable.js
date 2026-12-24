// Downloads. The file name comes from the visitor.
const express = require("express");
const fs = require("fs");
const path = require("path");
const { readFile } = require("fs/promises");

const app = express();
const UPLOADS = path.join(__dirname, "uploads");

app.get("/avatar", (req, res) => {
  fs.readFile("uploads/" + req.query.name, (error, data) => res.end(data));
});

app.get("/invoice", async (req, res) => {
  const file = path.join(UPLOADS, req.params.file);
  res.json({ text: await readFile(file, "utf8") });
});

app.get("/download", (req, res) => {
  res.sendFile(path.resolve(UPLOADS, req.query.file));
});

app.delete("/upload", (req, res) => {
  fs.unlinkSync(`${UPLOADS}/${req.body.name}`);
  res.sendStatus(204);
});
