const express = require("express");
const crypto = require("crypto");
const User = require("../models/User");
const RefreshToken = require("../models/RefreshToken");
const {
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
  hashToken,
} = require("../utils/tokens");

const router = express.Router();

const REFRESH_COOKIE_NAME = "refreshToken";
const REFRESH_COOKIE_OPTIONS = {
  httpOnly: true, // JS on the frontend can never read this cookie (XSS protection)
  secure: process.env.NODE_ENV === "production", // HTTPS only in prod
  // The frontend (Netlify) and backend are on different domains in production,
  // so the cookie must be allowed cross-site there. Locally "strict" is fine.
  sameSite: process.env.NODE_ENV === "production" ? "none" : "strict",
  path: "/api/auth", // only sent to auth routes, not every request
  maxAge: Number(process.env.REFRESH_TOKEN_EXPIRY_MS),
};

const ALLOWED_ROLES = ["Guest", "Host"];

// clearCookie must not get maxAge, or Express 4 overrides the expiry date
const { maxAge: _maxAge, ...CLEAR_COOKIE_OPTIONS } = REFRESH_COOKIE_OPTIONS;

// Reject non-string input (e.g. { "$ne": null }) before it reaches a query
const isText = (value) => typeof value === "string" && value.length > 0;

// Helper: issue a fresh access+refresh pair, store the new refresh token's
// hash in the DB, and set the refresh cookie on the response.
async function issueTokens(res, userId, familyId) {
  const accessToken = signAccessToken(userId);
  const refreshToken = signRefreshToken(userId, familyId);
  const tokenHash = hashToken(refreshToken);

  await RefreshToken.create({
    user: userId,
    tokenHash,
    familyId,
    expiresAt: new Date(
      Date.now() + Number(process.env.REFRESH_TOKEN_EXPIRY_MS),
    ),
  });

  res.cookie(REFRESH_COOKIE_NAME, refreshToken, REFRESH_COOKIE_OPTIONS);
  return accessToken;
}

// ---------- REGISTER ----------
router.post("/register", async (req, res) => {
  try {
    const { username, Role = "Guest", password } = req.body;
    if (!isText(username) || !isText(password)) {
      return res
        .status(400)
        .json({ message: "Username and password required" });
    }

    if (!ALLOWED_ROLES.includes(Role)) {
      return res.status(400).json({ message: "Invalid account type" });
    }

    const existing = await User.findOne({ username });
    if (existing) {
      return res.status(409).json({ message: "Username already taken" });
    }

    const user = await User.create({ username, Role, password });
    return res.status(201).json({
      user: { id: user._id, Role: user.Role, username: user.username },
      message: "User created",
      userId: user._id,
    });
  } catch (err) {
    if (err.code === 11000) {
      return res.status(409).json({ message: "Username already taken" });
    }
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

// ---------- LOGIN ----------
router.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!isText(username) || !isText(password)) {
      return res
        .status(400)
        .json({ message: "Username and password required" });
    }

    const user = await User.findOne({ username });
    if (!user) return res.status(401).json({ message: "Invalid credentials" });

    const isMatch = await user.comparePassword(password);
    if (!isMatch)
      return res.status(401).json({ message: "Invalid credentials" });

    const familyId = crypto.randomUUID(); // new rotation chain starts here
    const accessToken = await issueTokens(res, user._id.toString(), familyId);
    return res.json({
      accessToken,
      user: { id: user._id, Role: user.Role, username: user.username },
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

// ---------- REFRESH ----------
router.post("/refresh", async (req, res) => {
  const incomingToken = req.cookies?.[REFRESH_COOKIE_NAME];

  if (!incomingToken) {
    return res.status(401).json({ message: "No refresh token provided" });
  }

  // 1. Verify JWT signature + expiry
  let payload;
  try {
    payload = verifyRefreshToken(incomingToken);
  } catch (err) {
    res.clearCookie(REFRESH_COOKIE_NAME, CLEAR_COOKIE_OPTIONS);
    return res.status(401).json({
      message: "Refresh token invalid or expired. Please log in again.",
    });
  }

  const incomingHash = hashToken(incomingToken);

  try {
    const storedToken = await RefreshToken.findOne({ tokenHash: incomingHash });

    // 2. Token not found in DB at all -> never issued, or already deleted (expired/logged out)
    if (!storedToken) {
      res.clearCookie(REFRESH_COOKIE_NAME, CLEAR_COOKIE_OPTIONS);
      return res.status(401).json({
        message: "Refresh token not recognized. Please log in again.",
      });
    }

    // 3. REUSE DETECTED: this exact token was already rotated out before.
    //    Someone is replaying an old refresh token — likely theft.
    //    Kill the entire token family so both the attacker and the
    //    legitimate user are forced to log in again.
    if (storedToken.revoked) {
      await RefreshToken.updateMany(
        { familyId: storedToken.familyId },
        { revoked: true },
      );
      res.clearCookie(REFRESH_COOKIE_NAME, CLEAR_COOKIE_OPTIONS);
      return res.status(401).json({
        message:
          "Refresh token reuse detected. All sessions revoked — please log in again.",
      });
    }

    // 4. Valid, unused token -> rotate it
    const newAccessToken = await issueTokens(
      res,
      payload.userId,
      storedToken.familyId,
    );

    // Mark the old one as used/revoked so it can't be replayed
    storedToken.revoked = true;
    await storedToken.save();

    return res.json({ accessToken: newAccessToken });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

// ---------- LOGOUT ----------
router.post("/logout", async (req, res) => {
  const incomingToken = req.cookies?.[REFRESH_COOKIE_NAME];

  try {
    if (incomingToken) {
      const tokenHash = hashToken(incomingToken);
      await RefreshToken.findOneAndUpdate({ tokenHash }, { revoked: true });
    }

    res.clearCookie(REFRESH_COOKIE_NAME, CLEAR_COOKIE_OPTIONS);
    return res.json({ message: "Logged out" });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ message: "Server error" });
  }
});

module.exports = router;
