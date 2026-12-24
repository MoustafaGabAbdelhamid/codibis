// Network tools for the admin page. No shell is involved.
import express from "express";
import { execFile, execFileSync, spawn } from "node:child_process";
import { readdirSync } from "node:fs";

const app = express();

app.get("/ping", (req, res) => {
  execFile("ping", ["-c", "1", "--", req.query.host], (error, stdout) => res.json({ stdout }));
});

app.get("/lookup", (req, res) => {
  res.json({ answer: execFileSync("nslookup", [req.query.host]).toString() });
});

app.get("/trace", (req, res) => {
  const child = spawn("traceroute", [req.query.host]);
  child.on("close", (code) => res.json({ code }));
});

app.get("/count", (req, res) => {
  res.json({ count: readdirSync("/srv/shop").length });
});
