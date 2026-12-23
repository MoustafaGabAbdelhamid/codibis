// Settings of the shop. Every password comes from the environment.
const mysql = require("mysql2");
const jwt = require("jsonwebtoken");

const DB_PASSWORD = process.env.DB_PASSWORD;
const jwtSecret = process.env.JWT_SECRET;

const db = mysql.createConnection({
  host: "localhost",
  user: "shop",
  password: DB_PASSWORD,
});

class PaymentClient {
  apiKey = process.env.PAYMENT_API_KEY;
}

function sign(user) {
  return jwt.sign({ user }, jwtSecret);
}

module.exports = { db, sign, PaymentClient, DB_PASSWORD };
