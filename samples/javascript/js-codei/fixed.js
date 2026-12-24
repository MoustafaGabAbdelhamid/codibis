// A calculator and a filter. The visitor chooses from fixed actions.
const express = require("express");

const app = express();
const OPERATIONS = {
  add: (a, b) => a + b,
  multiply: (a, b) => a * b,
};
const CONDITIONS = {
  even: (item) => item % 2 === 0,
  large: (item) => item > 100,
};

app.get("/calculate", (req, res) => {
  const operation = OPERATIONS[req.query.operation];
  if (!operation) return res.sendStatus(400);
  res.json({ result: operation(Number(req.query.a), Number(req.query.b)) });
});

app.post("/filter", (req, res) => {
  const test = CONDITIONS[req.body.condition];
  if (!test) return res.sendStatus(400);
  res.json([1, 2, 3].filter((item) => test(item)));
});

app.post("/settings", (req, res) => {
  res.json({ result: JSON.parse(req.body.settings) });
});
