// A page and its server. Both copy input into HTML as it is.
const express = require("express");

const app = express();

app.get("/hello", (req, res) => {
  res.send(`<h1>Hello ${req.query.name}</h1>`);
});

app.get("/missing", (req, res) => {
  res.status(404).send("No page called " + req.params.page);
});

function showSearch() {
  const term = new URLSearchParams(window.location.search).get("q");
  document.getElementById("title").innerHTML = "Results for " + term;
  document.querySelector("#list").insertAdjacentHTML("beforeend", `<li>${term}</li>`);
}

function showTab() {
  document.write("<p>" + decodeURIComponent(location.hash.slice(1)) + "</p>");
}

window.addEventListener("message", (event) => {
  $("#news").html("<b>" + event.data.headline + "</b>");
});
