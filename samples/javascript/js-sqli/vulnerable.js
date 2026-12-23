// Shop search. The SQL text is built from what the visitor sends.
const express = require("express");
const mysql = require("mysql2");

const app = express();
const db = mysql.createPool({ host: "localhost", database: "shop" });

app.get("/user", (req, res) => {
  const id = req.query.id;
  const sql = "SELECT id, name FROM users WHERE id = " + id;
  db.query(sql, (error, rows) => res.json(rows));
});

app.get("/search", (req, res) => {
  const { term } = req.query;
  db.query(`SELECT id, name FROM products WHERE name LIKE '%${term}%'`, (error, rows) => res.json(rows));
});

app.post("/orders", async (req, res) => {
  let sql = "SELECT id, total FROM orders";
  if (req.body.status) {
    sql += " WHERE status = '" + req.body.status + "'";
  }
  const [rows] = await db.promise().query(sql);
  res.json(rows);
});
