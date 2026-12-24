// Login pages that only send the visitor to pages of this site.
const express = require("express");

const app = express();
const PAGES = ["/", "/orders", "/profile"];
const PARTNERS = { books: "https://books.example/", music: "https://music.example/" };

app.post("/login", (req, res) => {
  res.redirect(PAGES.includes(req.query.next) ? req.query.next : "/");
});

app.get("/logout", (req, res) => {
  let target = req.query.back;
  if (!target.startsWith("/") || target.startsWith("//") || target.startsWith("/\\")) target = "/";
  res.redirect(302, target);
});

app.get("/partner", (req, res) => {
  res.redirect(PARTNERS[req.query.site] || "/");
});

app.get("/return", (req, res) => {
  const link = new URL(req.query.to, "https://shop.example");
  const target = link.hostname === "shop.example" ? link.href : "/";
  res.writeHead(302, { Location: target });
  res.end();
});
