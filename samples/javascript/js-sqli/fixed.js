// Shop search. Every value is passed separately from the SQL text.
const express = require("express");
const mysql = require("mysql2");

const app = express();
const db = mysql.createPool({ host: "localhost", database: "shop" });

app.get("/user", (req, res) => {
  const id = req.query.id;
  db.query("SELECT id, name FROM users WHERE id = ?", [id], (error, rows) => res.json(rows));
});

app.get("/search", (req, res) => {
  const { term } = req.query;
  db.query("SELECT id, name FROM products WHERE name LIKE ?", [`%${term}%`], (error, rows) => res.json(rows));
});

app.post("/orders", async (req, res) => {
  let sql = "SELECT id, total FROM orders";
  const values = [];
  if (req.body.status) {
    sql += " WHERE status = ?";
    values.push(req.body.status);
  }
  const [rows] = await db.promise().query(sql, values);
  res.json(rows);
});
