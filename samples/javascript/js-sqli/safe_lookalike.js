// Queries that look risky but only contain numbers, checked names or fixed text.
const express = require("express");
const { Pool } = require("pg");

const app = express();
const pool = new Pool();
const COLUMNS = ["name", "price", "created_at"];
const DIRECTIONS = { up: "ASC", down: "DESC" };

app.get("/page", async (req, res) => {
  const offset = Number(req.query.offset) || 0;
  const { rows } = await pool.query(`SELECT * FROM products ORDER BY id LIMIT 20 OFFSET ${offset}`);
  res.json(rows);
});

app.get("/sorted", async (req, res) => {
  const column = req.query.sort;
  if (!COLUMNS.includes(column)) {
    return res.status(400).json({ error: "unknown column" });
  }
  const direction = DIRECTIONS[req.query.direction] || "ASC";
  const { rows } = await pool.query(`SELECT * FROM products ORDER BY ${column} ${direction}`);
  res.json(rows);
});

app.get("/country", async (req, res) => {
  const code = req.query.code;
  if (!/^[A-Z]{2}$/.test(code)) return res.sendStatus(400);
  const { rows } = await pool.query("SELECT * FROM shops WHERE country = '" + code + "'");
  res.json(rows);
});

app.get("/tagged", async (req, res) => {
  // A tagged template hands the value over separately.
  res.json(await sql`SELECT * FROM users WHERE id = ${req.query.id}`);
});

function run(text, values) {
  return pool.query(text, values);
}
