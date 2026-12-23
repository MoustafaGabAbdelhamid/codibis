// A page and its server. Input is shown as text, never as HTML.
const express = require("express");
const escapeHtml = require("escape-html");

const app = express();

app.get("/hello", (req, res) => {
  res.send(`<h1>Hello ${escapeHtml(req.query.name)}</h1>`);
});

app.get("/missing", (req, res) => {
  res.status(404).type("text/plain").send("No page called " + req.params.page);
});

function showSearch() {
  const term = new URLSearchParams(window.location.search).get("q");
  document.getElementById("title").textContent = "Results for " + term;
  const item = document.createElement("li");
  item.textContent = term;
  document.querySelector("#list").append(item);
}

function showTab() {
  document.querySelector("#tab").textContent = decodeURIComponent(location.hash.slice(1));
}

window.addEventListener("message", (event) => {
  if (event.origin !== "https://news.example") return;
  $("#news").text(event.data.headline);
});
