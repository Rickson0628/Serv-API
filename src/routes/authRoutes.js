const express = require("express");
const router = express.Router();

const authMiddleware = require("../middleware/authMiddleware");

const {
  startSignup,
  verifySignupEmail,
  resendSignupVerificationCode,
  login,
  forgotPassword,
  verifyPasswordResetCode,
  resendPasswordResetCode,
  resetPassword,
  getCurrentUser,
  logout,
} = require("../controllers/authController");

const {
   loginRateLimit,
   loginIpRateLimit,
   signupIpRateLimit,
   resendVerificationLimit,
   forgotPasswordLimit,
   verifySignupCodeRateLimit,
   verifyResetCodeRateLimit,
   resendResetCodeRateLimit,
   completePasswordResetRateLimit,
} = require("../middleware/rateLimitMiddleware");

// Signup
router.post("/signup", signupIpRateLimit,startSignup);
router.post("/verify-email", verifySignupCodeRateLimit, verifySignupEmail);
router.post("/resend-verification", resendVerificationLimit, resendSignupVerificationCode);

// Login
router.post("/login", loginIpRateLimit, loginRateLimit, login);

//Logout
router.post('/logout', logout )

// Password reset
router.post("/forgot-password",forgotPasswordLimit, forgotPassword);
router.post("/verify-reset-code", verifyResetCodeRateLimit,verifyPasswordResetCode);
router.post("/resend-reset-code", resendResetCodeRateLimit,resendPasswordResetCode);
router.patch("/reset-password", completePasswordResetRateLimit, resetPassword);

// Get current logged-in user
router.get("/me", authMiddleware, getCurrentUser);

module.exports = router;