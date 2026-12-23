// Commands that look risky but contain only checked or fixed values.
const express = require("express");
const { exec, spawn } = require("child_process");

const app = express();
const TOOLS = new Set(["status", "version"]);

app.get("/service", (req, res) => {
  const action = req.query.action;
  if (!TOOLS.has(action)) return res.sendStatus(400);
  exec("shopctl " + action, () => res.sendStatus(204));
});

app.get("/resize", (req, res) => {
  const width = parseInt(req.query.width, 10);
  exec(`convert logo.png -resize ${width} out.png`, () => res.sendStatus(204));
});

app.get("/branch", (req, res) => {
  const branch = req.query.branch;
  if (!/^[\w.-]+$/.test(branch)) return res.sendStatus(400);
  exec(`git log ${branch}`, () => res.sendStatus(204));
});

app.get("/list", (req, res) => {
  spawn("ls", ["-l", "--", req.query.folder]).on("close", () => res.sendStatus(204));
});

app.get("/match", (req, res) => {
  // exec() of a regular expression has nothing to do with a shell.
  const match = /(\d+)-(\d+)/.exec(req.query.range);
  res.json({ found: match !== null });
});
