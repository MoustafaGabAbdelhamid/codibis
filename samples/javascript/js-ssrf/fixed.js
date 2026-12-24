// Link preview service. Only known servers are asked.
const https = require("https");
const axios = require("axios");
const express = require("express");

const app = express();
const ALLOWED_HOSTS = new Set(["news.example", "images.example"]);

function checkAddress(address) {
  const link = new URL(address);
  if (link.protocol !== "https:" || !ALLOWED_HOSTS.has(link.hostname)) {
    throw new Error("this server is not allowed");
  }
}

app.get("/preview", async (req, res) => {
  const link = new URL(req.query.url);
  if (!ALLOWED_HOSTS.has(link.hostname)) return res.sendStatus(400);
  const page = await fetch(link, { redirect: "error" });
  res.json({ length: (await page.text()).length });
});

app.get("/status", (req, res) => {
  const host = req.query.host;
  if (!ALLOWED_HOSTS.has(host)) return res.sendStatus(400);
  https.get(`https://${host}/status`, (answer) => res.json({ code: answer.statusCode }));
});

async function download(address) {
  checkAddress(address);
  const answer = await axios.get(address, { responseType: "arraybuffer", maxRedirects: 0 });
  return answer.data;
}

app.get("/size", async (req, res) => {
  const file = await download(req.query.file);
  res.json({ size: file.length });
});

const HOOKS = { chat: "https://chat.example/hook", mail: "https://mail.example/hook" };

app.post("/ping", async (req, res) => {
  await axios({ method: "post", url: HOOKS[req.body.service], data: { ping: true } });
  res.sendStatus(204);
});
