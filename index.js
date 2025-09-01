const express = require("express");
const mongoose = require("mongoose");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const cors = require("cors");
const User = require("./models/user.model");
require("dotenv").config();


const app = express();

// --- View Engine Setup ---
app.set("view engine", "ejs");
app.set("views", __dirname + "/views");

// --- Middleware ---
app.use(express.static("public"));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cors());

app.use(
  session({
    secret: "yourSecretKey",   // change to strong secret in production
    resave: false,
    saveUninitialized: true,
    cookie: { secure: false }, // set true only if HTTPS
  })
);

// Make user available in all templates
app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  next();
});

// --- Database Connection ---
mongoose
  .connect(process.env.MONGO_URI, { dbName: "farmer" })
  .then(() => console.log("✅ MongoDB connected"))
  .catch((err) => console.error("❌ MongoDB connection error:", err));

// --- Routes ---
// Homepage
app.get("/", (req, res) => {
  res.render("home", { error: null });
});

// Signup page
app.get("/signup", (req, res) => {
  res.render("signup", { error: null });
});

// Login page
app.get("/login", (req, res) => {
  res.render("login", { error: null });
});

// Logout
app.get("/logout", (req, res) => {
  req.session.destroy(() => {
    res.redirect("/"); // ✅ back to homepage
  });
});

// Signup POST
app.post("/signup", async (req, res) => {
  try {
    const { username, email, password, confirmPassword } = req.body;

    if (!username || !email || !password || !confirmPassword) {
      return res.json({ success: false, message: "⚠️ All fields are required!" });
    }

    if (password.length < 6) {
      return res.json({ success: false, message: "⚠️ Password must be at least 6 characters!" });
    }

    if (password !== confirmPassword) {
      return res.json({ success: false, message: "⚠️ Passwords do not match!" });
    }

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.json({ success: false, message: "⚠️ Email already registered!" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = new User({ username, email, password: hashedPassword });
    await newUser.save();

    return res.json({ success: true, message: "✅ Signup successful! Redirecting..." });
  } catch (err) {
    console.error(err);
    return res.json({ success: false, message: "⚠️ Something went wrong, try again!" });
  }
});

// Login POST
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.render("login", { error: "⚠️ Email and Password required!" });
    }

    const user = await User.findOne({ email });
    if (!user) {
      return res.render("login", { error: "⚠️ Invalid Email or Password!" });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.render("login", { error: "⚠️ Invalid Email or Password!" });
    }

    req.session.user = user; // save session
    res.redirect("/");       // ✅ always go back to homepage
  } catch (err) {
    console.error(err);
    res.render("login", { error: "⚠️ Something went wrong!" });
  }
});

// --- Export for Vercel ---
module.exports = app;

// --- Local server only ---
if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => {
    console.log(`🚀 Server running at http://localhost:${PORT}/`);
  });
}
