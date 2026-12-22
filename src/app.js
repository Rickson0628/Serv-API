require("dotenv").config();
const csrfProtection = require("./middleware/csrfProtection");
const express = require("express");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const connectDB = require("./config/db");
const providerRoutes = require("./routes/providerRoutes");
const authRoutes = require("./routes/authRoutes");

const app = express();

app.use(express.json());
app.use(cookieParser());
app.use(
  cors({
    origin:process.env.FRONTEND_ORIGIN,
      credentials: true,
  }),
);
app.use(csrfProtection);
app.use(async (req, res, next) => {
  try {
    await connectDB();
    next();
  } catch (error) {
    console.error("MongoDB connection failed:", error);

    res.status(503).json({
      message: "Database temporarily unavailable.",
    });
  }
});

app.use("/api/auth/login", (req, res, next) => {
  console.log("Express IP:", req.ip);
  console.log("Forwarded IP:", req.get("x-forwarded-for"));
  console.log("Real IP:", req.get("x-real-ip"));

  next();
});

app.use("/api/providers", providerRoutes);
app.use("/api/auth", authRoutes);



app.get("/", (req, res) => {
  res.send("Hello World");
});




module.exports = app;