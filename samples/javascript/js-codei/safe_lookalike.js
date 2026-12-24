// Code that looks like it runs input, but does not.
const express = require("express");

const app = express();
const total = eval("1 + 2");

app.get("/later", (req, res) => {
  const name = req.query.name;
  setTimeout(() => console.log("late", name), 1000);
  res.json({ total });
});

app.get("/sum", (req, res) => {
  const expression = req.query.expression;
  if (!/^[0-9+*/ ().-]+$/.test(expression)) return res.sendStatus(400);
  res.json({ result: eval(expression) });
});

class Shapes {
  // A method of our own that only shares the name.
  eval(text) {
    return text.length;
  }
}

app.get("/shape", (req, res) => {
  res.json(new Shapes().eval(req.query.shape));
});
