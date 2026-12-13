require("dotenv").config();
const express = require("express");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const connectDB = require("./config/db");

const authRoutes = require("./routes/auth");
const protectedRoutes = require("./routes/protected");
const listingRoutes = require("./routes/listings");

const app = express();

// Hosting platforms sit behind a proxy; needed so secure cookies work over HTTPS
app.set("trust proxy", 1);

connectDB();

app.use(
  cors({
    origin: process.env.CLIENT_URL, // your React app's URL
    credentials: true, // allow cookies to be sent
  }),
);
// Listing photos need a larger body limit, so this goes before the default parser
app.use("/api/listings", express.json({ limit: "4mb" }), listingRoutes);
app.use(express.json());
app.use(cookieParser());

app.use("/api/auth", authRoutes);
app.use("/api", protectedRoutes);
app.get("/", (req, res) => res.send("Auth API running"));

const PORT = process.env.PORT || 5000;
app.listen(PORT, () =>
  console.log(`Server running on http://localhost:${PORT}`),
);
