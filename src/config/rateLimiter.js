
const { Ratelimit } = require("@upstash/ratelimit");
const redis = require("./redis");

// Login: 100 requests per 15 minutes, per IP.
const loginIpLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(100, "15 m"),
  prefix: "serv:login:ip",
});

// Login: 10 requests per 15 minutes, per account (email + role).
const loginAccountLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(10, "15 m"),
  prefix: "serv:login:account",
});

// Signup: 20 requests per hour, per IP.
const signupIpLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(20, "60 m"),
  prefix: "serv:signup:ip",
});

// Resend signup verification: 3 requests per 15 minutes, per account.
const resendVerificationLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(3, "15 m"),
  prefix: "serv:resend-verification:account",
});

// Verify signup code: 5 attempts per 10 minutes, per account.
const verifySignupCodeLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(5, "10 m"),
  prefix: "serv:verify-signup:account",
});

// Forgot password: 5 requests per 15 minutes, per account.
const forgotPasswordLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(5, "15 m"),
  prefix: "serv:forgot-password:account",
});

// Verify reset code: 5 attempts per 10 minutes, per account.
const verifyResetCodeLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(5, "10 m"),
  prefix: "serv:verify-reset:account",
});

// Resend reset code: 3 requests per 15 minutes, per account.
const resendResetCodeLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(3, "15 m"),
  prefix: "serv:resend-reset:account",
});

// Complete password reset: 5 requests per 10 minutes, per reset token.
const completePasswordResetLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(5, "10 m"),
  prefix: "serv:reset-password:token",
});

module.exports = {
  loginIpLimiter,
  loginAccountLimiter,
  signupIpLimiter,
  resendVerificationLimiter,
  verifySignupCodeLimiter,
  forgotPasswordLimiter,
  verifyResetCodeLimiter,
  resendResetCodeLimiter,
  completePasswordResetLimiter,
};
