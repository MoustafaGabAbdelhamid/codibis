// Output that looks risky but is JSON, cleaned, a number or fixed text.
const express = require("express");

const app = express();
const TABS = ["news", "shop"];

app.get("/data", (req, res) => {
  res.send({ name: req.query.name });
});

app.get("/page", (req, res) => {
  const page = Number.parseInt(req.query.page, 10);
  res.send(`<p>Page ${page}</p>`);
});

app.get("/export", (req, res) => {
  res.setHeader("Content-Type", "text/csv");
  res.send("name\n" + req.query.name);
});

function showComment(box) {
  box.innerHTML = DOMPurify.sanitize(location.hash);
  box.innerHTML = "";
}

function showTab(box) {
  const tab = location.hash.slice(1);
  if (TABS.includes(tab)) {
    box.innerHTML = `<h2>${tab}</h2>`;
  }
}

function showLink(box) {
  const term = new URLSearchParams(location.search).get("q");
  box.innerHTML = `<a href="/search?q=${encodeURIComponent(term)}">Again</a>`;
}

function showNames(box, search) {
  const names = search.split(",").map((name) => name.trim());
  box.replaceChildren(...names);
}
