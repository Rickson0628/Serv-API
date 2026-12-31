const jwt = require("jsonwebtoken");
const User = require("../models/User");

async function authMiddleware(req, res, next) {
  const token = req.cookies?.sessionToken;

  if (!token) {
    return res.status(401).json({
      message: "Unauthorized. No token provided.",
    });
  }

  let decoded;

  // Verify the JWT signature and expiration.
  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET, {
      algorithms: ["HS256"],
    });
  } catch (err) {
    return res.status(401).json({
      message: "Invalid or expired token.",
    });
  }

  // Reject tokens with invalid or missing authentication claims.
  if (
    typeof decoded.id !== "string" ||
    !/^[a-fA-F0-9]{24}$/.test(decoded.id) ||
    !Number.isSafeInteger(decoded.tokenVersion) ||
    decoded.tokenVersion < 0
  ) {
    return res.status(401).json({
      message: "Invalid session. Please log in again.",
    });
  }

  try {
    // Retrieve only the fields required for session authorization.
    const user = await User.findById(decoded.id).select(
      "role tokenVersion",
    );

    // Reject deleted accounts and invalidated sessions.
    if (!user || user.tokenVersion !== decoded.tokenVersion) {
      return res.status(401).json({
        message: "Session is no longer valid. Please log in again.",
      });
    }

    // Attach the authenticated user's current identity and role.
    req.user = {
      id: user._id.toString(),
      role: user.role,
      tokenVersion: user.tokenVersion,
    };

    next();
  } catch (err) {
    console.error("Authentication failed:", err.name, err.code);

    return res.status(500).json({
      message: "Internal server error.",
    });
  }
}

module.exports = authMiddleware;