// Link preview service. The visitor decides which server is asked.
const https = require("https");
const axios = require("axios");
const express = require("express");

const app = express();

app.get("/preview", async (req, res) => {
  const page = await fetch(req.query.url);
  res.json({ length: (await page.text()).length });
});

app.get("/status", (req, res) => {
  https.get(`https://${req.query.host}/status`, (answer) => res.json({ code: answer.statusCode }));
});

async function download(address) {
  const answer = await axios.get(address, { responseType: "arraybuffer" });
  return answer.data;
}

app.get("/size", async (req, res) => {
  const file = await download(req.query.file);
  res.json({ size: file.length });
});

app.post("/ping", async (req, res) => {
  await axios({ method: "post", url: req.body.webhook, data: { ping: true } });
  res.sendStatus(204);
});
