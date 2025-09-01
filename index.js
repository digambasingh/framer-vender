const express = require("express");
const mongoose = require("mongoose");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const User = require("./models/user.model");
require("dotenv").config();

const app = express();

// middleware
app.use(express.static("public"));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(
  session({
    secret: "yourSecretKey", // change this in production
    resave: false,
    saveUninitialized: true,
    cookie: { secure: false }, // true only with HTTPS
  })
);

const cors = require("cors");
app.use(cors());

// Database connection
mongoose
  .connect(process.env.MONGO_URI, {
    dbName: "farmer",
  })
  .then(() => console.log("✅ MongoDB connected"))
  .catch((err) => console.error("❌ MongoDB connection error:", err));

// Routes
app.get("/", (req, res) => {
  res.json({ message: "Welcome to Farmer Backend!" });
});

app.post("/signup", async (req, res) => {
  try {
    const { username, email, password, confirmPassword } = req.body;

    if (!username || !email || !password || !confirmPassword) {
      return res
        .status(400)
        .json({ success: false, message: "⚠️ All fields are required!" });
    }

    if (password.length < 6) {
      return res.status(400).json({
        success: false,
        message: "⚠️ Password must be at least 6 characters!",
      });
    }

    if (password !== confirmPassword) {
      return res
        .status(400)
        .json({ success: false, message: "⚠️ Passwords do not match!" });
    }

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res
        .status(400)
        .json({ success: false, message: "⚠️ Email already registered!" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = new User({ username, email, password: hashedPassword });
    await newUser.save();

    return res.json({
      success: true,
      message: "✅ Signup successful! You can log in now.",
    });
  } catch (err) {
    console.error(err);
    return res
      .status(500)
      .json({ success: false, message: "⚠️ Something went wrong, try again!" });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res
        .status(400)
        .json({ success: false, message: "⚠️ Email and Password required!" });
    }

    const user = await User.findOne({ email });
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "⚠️ Invalid Email or Password!" });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res
        .status(401)
        .json({ success: false, message: "⚠️ Invalid Email or Password!" });
    }

    req.session.user = user;
    return res.json({ success: true, message: "✅ Login successful!" });
  } catch (err) {
    console.error(err);
    return res
      .status(500)
      .json({ success: false, message: "⚠️ Something went wrong!" });
  }
});

app.get("/logout", (req, res) => {
  req.session.destroy(() => {
    res.json({ success: true, message: "✅ Logged out successfully!" });
  });
});

// ❌ DON'T use app.listen() on Vercel
module.exports = app;
