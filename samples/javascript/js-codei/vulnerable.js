// A calculator and a filter. Both run what the visitor types.
const express = require("express");
const vm = require("vm");

const app = express();

app.get("/calculate", (req, res) => {
  const result = eval(req.query.expression);
  res.json({ result });
});

app.post("/filter", (req, res) => {
  const test = new Function("item", "return " + req.body.condition);
  res.json([1, 2, 3].filter((item) => test(item)));
});

app.post("/sandbox", (req, res) => {
  res.json({ result: vm.runInNewContext(req.body.code) });
});
