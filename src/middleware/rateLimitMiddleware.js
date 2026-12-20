
const { createHash } = require("node:crypto");

const {
  loginAccountLimiter,
  loginIpLimiter,
  signupIpLimiter,
  resendVerificationLimiter,
  forgotPasswordLimiter,
} = require("../config/rateLimiter");

// Creates a consistent identifier for an account
function getAccountIdentifier(email, role) {
  const normalizedEmail = email.trim().toLowerCase();

  return createHash("sha256")
    .update(`${role}:${normalizedEmail}`)
    .digest("hex");
}

// TODO: Implement trusted client IP extraction
// after verifying the Vercel proxy behavior.
function getTrustedClientIp(req) {
  return null;
}

// 1. Login — Account-based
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
    const { success } =
      await loginAccountLimiter.limit(identifier);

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

// 2. Login — IP-based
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

// 3. Signup — IP-based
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

// 4. Resend verification — Account-based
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
    const { success } =
      await resendVerificationLimiter.limit(identifier);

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

// 5. Forgot password — Account-based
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
    const { success } =
      await forgotPasswordLimiter.limit(identifier);

    if (!success) {
      return res.status(429).json({
        message: "Too many password reset requests. Please try again later.",
      });
    }

    return next();
  } catch (error) {
    console.error("Password reset rate limiter failed:", error);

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
};
