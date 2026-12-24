// Login pages that send the visitor to an address taken from the link.
const express = require("express");

const app = express();

app.post("/login", (req, res) => {
  res.redirect(req.query.next || "/");
});

app.get("/logout", (req, res) => {
  let target = req.query.back;
  if (!target.startsWith("/")) target = "/";
  res.redirect(302, target);
});

function leave(res, address) {
  res.redirect("https://" + address);
}

app.get("/partner", (req, res) => {
  leave(res, req.query.site);
});

app.get("/return", (req, res) => {
  res.writeHead(302, { Location: req.query.to });
  res.end();
});
