// Network tools for the admin page. The host name goes into a shell.
import express from "express";
import { exec, execSync, spawn } from "node:child_process";

const app = express();

app.get("/ping", (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (error, stdout) => res.json({ stdout }));
});

app.get("/lookup", (req, res) => {
  const command = "nslookup " + req.query.host;
  res.json({ answer: execSync(command).toString() });
});

app.get("/trace", (req, res) => {
  const child = spawn("traceroute", [req.query.host], { shell: true });
  child.on("close", (code) => res.json({ code }));
});

app.get("/count", (req, res) => {
  const child = spawn("sh", ["-c", "ls /srv/" + req.query.folder + " | wc -l"]);
  child.on("close", (code) => res.json({ code }));
});
