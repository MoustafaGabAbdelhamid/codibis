// Web requests with input in them, but the server is always the same one.
const axios = require("axios");
const express = require("express");

const app = express();
const API = process.env.API || "https://api.example";

app.get("/user", async (req, res) => {
  const answer = await fetch(`https://api.example/users/${encodeURIComponent(req.query.name)}`);
  res.json(await answer.json());
});

app.get("/search", async (req, res) => {
  const answer = await axios.get("https://api.example/search", { params: { q: req.query.q } });
  res.json(answer.data);
});

app.get("/order", async (req, res) => {
  const answer = await fetch(API + "/orders/" + req.query.id);
  res.json(await answer.json());
});

app.post("/message", async (req, res) => {
  await axios.post("https://chat.example/hook", { text: req.body.text });
  res.sendStatus(204);
});
