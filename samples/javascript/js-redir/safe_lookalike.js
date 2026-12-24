// Redirects with input in them that always stay on a known site.
const express = require("express");

const app = express();

app.get("/order", (req, res) => {
  res.redirect(`/orders/${req.query.id}`);
});

app.post("/upload", (req, res) => {
  res.redirect(req.originalUrl);
});

app.get("/help", (req, res) => {
  res.redirect("https://help.example/search?q=" + encodeURIComponent(req.query.q));
});

app.get("/back", (req, res) => {
  res.redirect(req.get("Referrer") || "/");
});
