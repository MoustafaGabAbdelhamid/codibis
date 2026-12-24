// File names from the visitor that cannot leave the folder.
const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
const REPORTS = { daily: "daily.pdf", weekly: "weekly.pdf" };

app.get("/report", (req, res) => {
  const file = REPORTS[req.query.kind];
  if (!file) return res.sendStatus(404);
  res.sendFile(path.join(__dirname, "reports", file));
});

app.get("/invoice", (req, res) => {
  const number = req.query.number;
  if (!/^[A-Z]{2}-\d{4,8}$/.test(number)) return res.sendStatus(400);
  fs.createReadStream(`/srv/shop/invoices/${number}.txt`).pipe(res);
});

app.get("/photo", (req, res) => {
  const name = req.query.name;
  if (name.includes("..")) return res.sendStatus(400);
  fs.createReadStream("/srv/shop/photos/" + name).pipe(res);
});

function loadSettings(folder) {
  return JSON.parse(fs.readFileSync(path.join(folder, "settings.json"), "utf8"));
}

module.exports = { loadSettings };
