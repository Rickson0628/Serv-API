
const { createHash } = require("node:crypto");
const { isIP } = require("node:net");

const {
  loginAccountLimiter,
  loginIpLimiter,
  signupIpLimiter,
  resendVerificationLimiter,
  forgotPasswordLimiter,
  verifySignupCodeLimiter,
  verifyResetCodeLimiter,
  resendResetCodeLimiter,
  completePasswordResetLimiter,
} = require("../config/rateLimiter");

// Generate a consistent account identifier using email and role.
function getAccountIdentifier(email, role) {
  const normalizedEmail = email.trim().toLowerCase();

  return createHash("sha256")
    .update(`${role}:${normalizedEmail}`)
    .digest("hex");
}

// Extract client IP. Production proxy trust still needs verification.
function getTrustedClientIp(req) {
  const candidateIp =
    process.env.VERCEL === "1"
      ? req.get("x-real-ip")
      : req.ip;

  if (typeof candidateIp !== "string" || !isIP(candidateIp)) {
    return null;
  }

  return candidateIp;
}

// Login: 10 requests per 15 minutes, per account.
async function loginRateLimit(req, res, next) {
  const { email, role } = req.body ?? {};

  if (
    typeof email !== "string" ||
    !email.trim() ||
    !["customer", "provider"].includes(role)
  ) {
    return next();
  }

  const identifier = getAccountIdentifier(email, role);

  try {
    const { success } = await loginAccountLimiter.limit(identifier);

    if (!success) {
      return res.status(429).json({
        message: "Too many login attempts. Please try again later.",
      });
    }

    return next();
  } catch (error) {
    console.error("Login account rate limiter failed:", error);

    return res.status(503).json({
      message: "Service temporarily unavailable.",
    });
  }
}

// Login: 100 requests per 15 minutes, per IP.
async function loginIpRateLimit(req, res, next) {
  const clientIp = getTrustedClientIp(req);

  if (!clientIp) {
    return res.status(503).json({
      message: "Rate limiting temporarily unavailable.",
    });
  }

  try {
    const { success } = await loginIpLimiter.limit(clientIp);

    if (!success) {
      return res.status(429).json({
        message: "Too many login requests. Please try again later.",
      });
    }

    return next();
  } catch (error) {
    console.error("Login IP rate limiter failed:", error);

    return res.status(503).json({
      message: "Service temporarily unavailable.",
    });
  }
}

// Signup: 20 requests per hour, per IP.
async function signupIpRateLimit(req, res, next) {
  const clientIp = getTrustedClientIp(req);

  if (!clientIp) {
    return res.status(503).json({
      message: "Rate limiting temporarily unavailable.",
    });
  }

  try {
    const { success } = await signupIpLimiter.limit(clientIp);

    if (!success) {
      return res.status(429).json({
        message: "Too many signup requests. Please try again later.",
      });
    }

    return next();
  } catch (error) {
    console.error("Signup IP rate limiter failed:", error);

    return res.status(503).json({
      message: "Service temporarily unavailable.",
    });
  }
}

// Resend signup verification: 3 requests per 15 minutes, per account.
async function resendVerificationLimit(req, res, next) {
  const { email, role } = req.body ?? {};

  if (
    typeof email !== "string" ||
    !email.trim() ||
    !["customer", "provider"].includes(role)
  ) {
    return next();
  }

  const identifier = getAccountIdentifier(email, role);

  try {
    const { success } = await resendVerificationLimiter.limit(identifier);

    if (!success) {
      return res.status(429).json({
        message: "Too many verification requests. Please try again later.",
      });
    }

    return next();
  } catch (error) {
    console.error("Verification rate limiter failed:", error);

    return res.status(503).json({
      message: "Service temporarily unavailable.",
    });
  }
}

// Forgot password: 5 requests per 15 minutes, per account.
async function forgotPasswordLimit(req, res, next) {
  const { email, role } = req.body ?? {};

  if (
    typeof email !== "string" ||
    !email.trim() ||
    !["customer", "provider"].includes(role)
  ) {
    return next();
  }

  const identifier = getAccountIdentifier(email, role);

  try {
    const { success } = await forgotPasswordLimiter.limit(identifier);

    if (!success) {
      return res.status(429).json({
        message: "Too many password reset requests. Please try again later.",
      });
    }

    return next();
  } catch (error) {
    console.error("Forgot password rate limiter failed:", error);

    return res.status(503).json({
      message: "Service temporarily unavailable.",
    });
  }
}

// Verify signup code: 5 attempts per 10 minutes, per account.
async function verifySignupCodeRateLimit(req, res, next) {
  const { email, role } = req.body ?? {};

  if (
    typeof email !== "string" ||
    !email.trim() ||
    !["customer", "provider"].includes(role)
  ) {
    return next();
  }

  const identifier = getAccountIdentifier(email, role);

  try {
    const { success } = await verifySignupCodeLimiter.limit(identifier);

    if (!success) {
      return res.status(429).json({
        message: "Too many verification attempts. Please try again later.",
      });
    }

    return next();
  } catch (error) {
    console.error("Signup verification rate limiter failed:", error);

    return res.status(503).json({
      message: "Service temporarily unavailable.",
    });
  }
}

// Verify reset code: 5 attempts per 10 minutes, per account.
async function verifyResetCodeRateLimit(req, res, next) {
  const { email, role } = req.body ?? {};

  if (
    typeof email !== "string" ||
    !email.trim() ||
    !["customer", "provider"].includes(role)
  ) {
    return next();
  }

  const identifier = getAccountIdentifier(email, role);

  try {
    const { success } = await verifyResetCodeLimiter.limit(identifier);

    if (!success) {
      return res.status(429).json({
        message: "Too many reset code attempts. Please try again later.",
      });
    }

    return next();
  } catch (error) {
    console.error("Reset code verification limiter failed:", error);

    return res.status(503).json({
      message: "Service temporarily unavailable.",
    });
  }
}

// Resend reset code: 3 requests per 15 minutes, per account.
async function resendResetCodeRateLimit(req, res, next) {
  const { email, role } = req.body ?? {};

  if (
    typeof email !== "string" ||
    !email.trim() ||
    !["customer", "provider"].includes(role)
  ) {
    return next();
  }

  const identifier = getAccountIdentifier(email, role);

  try {
    const { success } = await resendResetCodeLimiter.limit(identifier);

    if (!success) {
      return res.status(429).json({
        message: "Too many reset code requests. Please try again later.",
      });
    }

    return next();
  } catch (error) {
    console.error("Resend reset code limiter failed:", error);

    return res.status(503).json({
      message: "Service temporarily unavailable.",
    });
  }
}

// Complete password reset: 5 attempts per 10 minutes, per reset token.
async function completePasswordResetRateLimit(req, res, next) {
  const resetToken = req.cookies?.resetToken;

  if (typeof resetToken !== "string" || !resetToken) {
    return next();
  }

  const identifier = createHash("sha256")
    .update(resetToken)
    .digest("hex");

  try {
    const { success } = await completePasswordResetLimiter.limit(identifier);

    if (!success) {
      return res.status(429).json({
        message: "Too many password reset attempts. Please try again later.",
      });
    }

    return next();
  } catch (error) {
    console.error("Complete password reset limiter failed:", error);

    return res.status(503).json({
      message: "Service temporarily unavailable.",
    });
  }
}

module.exports = {
  loginRateLimit,
  loginIpRateLimit,
  signupIpRateLimit,
  resendVerificationLimit,
  forgotPasswordLimit,
  verifySignupCodeRateLimit,
  verifyResetCodeRateLimit,
  resendResetCodeRateLimit,
  completePasswordResetRateLimit,
};
