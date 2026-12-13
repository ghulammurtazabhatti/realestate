const { verifyAccessToken } = require("../utils/tokens");

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization; // "Bearer <token>"

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "No access token provided" });
  }

  const token = authHeader.split(" ")[1];

  try {
    const payload = verifyAccessToken(token);
    req.userId = payload.userId;
    next();
  } catch (err) {
    // Expired or invalid — frontend should catch this 401 and try /refresh
    return res.status(401).json({ message: "Access token invalid or expired" });
  }
}

module.exports = requireAuth;
