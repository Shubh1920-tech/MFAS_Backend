const express = require("express");
const cors = require("cors");
require("dotenv").config();
const db = require("./db");

const app = express();

app.use(cors());
app.use(express.json());

app.get("/", (req, res) => {
  res.send("MFAS Backend Running ");
});


app.post("/generate-otp", (req, res) => {
  const { user_id, username, email, phone_number, auth_method } = req.body;

  if (!username || !email || !auth_method) {
    return res.status(400).json({ message: "Required fields missing" });
  }

  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  const expiresAt = new Date(Date.now() + 5 * 60000); // 5 minutes

  const query = `
    INSERT INTO Multi_Factor_Auth 
    (user_id, username, email, phone_number, auth_method, otp_code, otp_expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `;

  db.query(
    query,
    [user_id, username, email, phone_number, auth_method, otp, expiresAt],
    (err, result) => {
      if (err) return res.status(500).json(err);

      res.json({
        message: "OTP Generated Successfully",
        auth_id: result.insertId,
        otp: otp,
      });
    }
  );
});

app.post("/verify-otp", (req, res) => {
  const { auth_id, otp_code } = req.body;

  const query = "SELECT * FROM Multi_Factor_Auth WHERE auth_id = ?";

  db.query(query, [auth_id], (err, results) => {
    if (results.length === 0)
      return res.status(404).json({ message: "Record not found" });

    const record = results[0];

    if (new Date() > new Date(record.otp_expires_at)) {
      db.query(
        "UPDATE Multi_Factor_Auth SET verification_status='Expired' WHERE auth_id=?",
        [auth_id]
      );
      return res.json({ message: "OTP Expired" });
    }

    if (record.otp_code === otp_code) {
      db.query(
        "UPDATE Multi_Factor_Auth SET verification_status='Verified' WHERE auth_id=?",
        [auth_id]
      );
      return res.json({ message: "OTP Verified Successfully" });
    } else {
      db.query(
        "UPDATE Multi_Factor_Auth SET verification_status='Failed' WHERE auth_id=?",
        [auth_id]
      );
      return res.json({ message: "Invalid OTP" });
    }
  });
});

app.get("/logs", (req, res) => {
  db.query("SELECT * FROM Multi_Factor_Auth ORDER BY created_at DESC", 
  (err, results) => {
    if (err) return res.status(500).json(err);
    res.json(results);
  });
});


app.delete("/delete/:id", (req, res) => {
  db.query(
    "DELETE FROM Multi_Factor_Auth WHERE auth_id = ?",
    [req.params.id],
    (err) => {
      if (err) return res.status(500).json(err);
      res.json({ message: "Record Deleted Successfully" });
    }
  );
});

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
