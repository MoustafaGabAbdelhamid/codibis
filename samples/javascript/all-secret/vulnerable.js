// Settings of the shop, with real-looking passwords in the code.
const mysql = require("mysql2");
const jwt = require("jsonwebtoken");

const DB_PASSWORD = "Zq8#kLm2Vx9T";
const jwtSecret = process.env.JWT_SECRET || "h4rdC0ded-Fallback!";

const db = mysql.createConnection({
  host: "localhost",
  user: "shop",
  password: "S3cr3t!pw",
});

class PaymentClient {
  apiKey = `9fK2-xQ7v-Lm3P`;
}

function sign(user) {
  return jwt.sign({ user }, jwtSecret);
}

module.exports = { db, sign, PaymentClient, DB_PASSWORD };
