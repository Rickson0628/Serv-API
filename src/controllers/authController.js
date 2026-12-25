require("dotenv").config();

const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const crypto = require("node:crypto");

const User = require("../models/User");
const PendingUser = require("../models/PendingUser");
const sendEmail = require("../utils/sendEmail");

const {
  isValidBody,
  isValidName,
  isValidEmail,
  isValidPassword,
  isValidLoginPassword,
  isValidVerificationCode,
  isValidRole,
  normalizeEmail,
} = require("../utils/validators");

const CURRENT_TERMS_VERSION = "1.0";
const RESET_CODE_TTL_MS = 10 * 60 * 1000;
const RESET_TOKEN_TTL_MS = 10 * 60 * 1000;
const MAX_RESET_CODE_ATTEMPTS = 5;
const MAX_SIGNUP_CODE_ATTEMPTS = 5;

const resetCookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  path: "/",
};

// Generate a cryptographically secure 6-digit code
function generateSixDigitCode() {
  return crypto.randomInt(100000, 1000000).toString();
}

// Hash a password reset code using a secret key
function hashVerificationCode(userId, code) {
  return crypto
    .createHmac("sha256", process.env.RESET_CODE_SECRET)
    .update(`${userId}:${code}`)
    .digest("hex");
}

// Hash a random reset token
function hashResetToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

// Issue a new password reset code
async function issuePasswordResetCode(user) {
  const code = generateSixDigitCode();

  user.passwordResetCodeHash = hashVerificationCode(user._id, code);

  user.passwordResetExpiresAt = new Date(Date.now() + RESET_CODE_TTL_MS);

  user.passwordResetAttempts = 0;

  // Invalidate previous reset authorization
  user.passwordResetTokenHash = null;
  user.passwordResetTokenExpiresAt = null;

  await user.save();

  return code;
}

// ======================================================
// SIGNUP
// ======================================================

// Start signup and send verification code

async function startSignup(req, res) {
  try {
    if (!isValidBody(req.body)) {
      return res.status(400).json({
        message: "Invalid request body.",
      });
    }

    const { firstName, lastName, email, password, role, agreeToTerms } =
      req.body;

    if (!isValidName(firstName) || !isValidName(lastName)) {
      return res.status(400).json({
        message:
          "Valid first and last names are required (max 50 characters each).",
      });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({
        message: "Invalid email address.",
      });
    }

    if (!isValidPassword(password)) {
      return res.status(400).json({
        message:
          "Password must be at least 8 characters and cannot exceed the maximum supported length.",
      });
    }

    if (agreeToTerms !== true) {
      return res.status(400).json({
        message: "You must agree to the Terms of Service.",
      });
    }

    if (!isValidRole(role)) {
      return res.status(400).json({
        message: "Invalid account type.",
      });
    }

    const normalizedEmail = normalizeEmail(email);
    const normalizedFirstName = firstName.trim();
    const normalizedLastName = lastName.trim();

    // Check whether a registered account already exists
    const existingUser = await User.findOne({
      email: normalizedEmail,
      role,
    });

    if (existingUser) {
      return res.status(409).json({
        message: `A ${role} account with this email already exists. Please log in instead.`,
      });
    }

    // Check whether a pending signup exists
    const existingPendingUser = await PendingUser.findOne({
      email: normalizedEmail,
      role,
    });

    const cooldownMs = 60 * 1000;

    // Initial cooldown check for user feedback
    if (existingPendingUser?.verificationCodeIssuedAt) {
      const cooldownEndsAt =
        existingPendingUser.verificationCodeIssuedAt.getTime() + cooldownMs;

      const remainingMs = cooldownEndsAt - Date.now();

      if (remainingMs > 0) {
        const secondsLeft = Math.ceil(remainingMs / 1000);

        return res.status(429).json({
          message: `A verification code has already been sent. Please wait ${secondsLeft} seconds before requesting a new one.`,
        });
      }
    }

    // Generate password hash and verification code
    const hashPassword = await bcrypt.hash(password, 12);
    const verificationCode = generateSixDigitCode();

    const verificationCodeIssuedAt = new Date();

    const verificationCodeExpiresAt = new Date(
      verificationCodeIssuedAt.getTime() + 10 * 60 * 1000,
    );

    const cooldownThreshold = new Date(
      verificationCodeIssuedAt.getTime() - cooldownMs,
    );

    if (existingPendingUser) {
      // Update an existing pending signup
      const hashedVerificationCode = hashVerificationCode(
        existingPendingUser._id,
        verificationCode,
      );

      const updatedPendingUser = await PendingUser.findOneAndUpdate(
        {
          _id: existingPendingUser._id,
          verificationCodeIssuedAt: {
            $lte: cooldownThreshold,
          },
        },
        {
          $set: {
            firstName: normalizedFirstName,
            lastName: normalizedLastName,
            password: hashPassword,
            verificationCodeHash: hashedVerificationCode,
            verificationCodeExpiresAt,
            verificationCodeIssuedAt,
            verificationAttempts: 0,
            termsVersion: CURRENT_TERMS_VERSION,
            termsAcceptedAt: new Date(),
          },
        },
        {
          new: true,
          runValidators: true,
        },
      );

      if (!updatedPendingUser) {
        return res.status(409).json({
          message:
            "The signup request has changed or another code was recently requested. Please try again shortly.",
        });
      }
    } else {
      // Create a new pending signup
      const pendingUser = new PendingUser({
        firstName: normalizedFirstName,
        lastName: normalizedLastName,
        email: normalizedEmail,
        password: hashPassword,
        role,
        termsVersion: CURRENT_TERMS_VERSION,
        termsAcceptedAt: new Date(),
        verificationCodeExpiresAt,
        verificationCodeIssuedAt,
        verificationAttempts: 0,
      });

      const hashedVerificationCode = hashVerificationCode(
        pendingUser._id,
        verificationCode,
      );

      pendingUser.verificationCodeHash = hashedVerificationCode;

      await pendingUser.save();
    }

    // Send email only after a successful database write
    const info = await sendEmail(
      normalizedEmail,
      "Verify Your Serv Email",
      `Your Serv verification code is ${verificationCode}. This code will expire in 10 minutes.`,
      `
        <h2>Verify Your Email</h2>

        <p>Thank you for signing up for Serv.</p>

        <p>Your verification code is:</p>

        <h1>${verificationCode}</h1>

        <p>This code will expire in 10 minutes.</p>

        <p>If you did not create a Serv account, you can ignore this email.</p>

        <p>Thank you,<br>Serv Team</p>
      `,
    );

    if (info.accepted && info.accepted.length > 0) {
      return res.status(200).json({
        message: "Verification code sent successfully.",
      });
    }

    return res.status(500).json({
      message: "Unable to send verification email.",
    });
  } catch (err) {
    // Handle simultaneous first-time signup requests
    if (err.code === 11000 && err.keyPattern?.email && err.keyPattern?.role) {
      return res.status(409).json({
        message: "A signup is already in progress. Please try again shortly.",
      });
    }

    console.error("Signup failed:", err.name, err.code);

    return res.status(500).json({
      message: "Internal server error.",
    });
  }
}

// ======================================================
// VERIFY SIGNUP EMAIL
// ======================================================
async function verifySignupEmail(req, res) {
  try {
    // 1. Validate request
    if (!isValidBody(req.body)) {
      return res.status(400).json({
        message: "Invalid request body.",
      });
    }

    const { email, role, verificationCode } = req.body;

    if (!isValidRole(role)) {
      return res.status(400).json({
        message: "Invalid account type.",
      });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({
        message: "Invalid email address.",
      });
    }

    if (!isValidVerificationCode(verificationCode)) {
      return res.status(400).json({
        message: "Invalid verification code format.",
      });
    }

    const normalizedEmail = normalizeEmail(email);

    // 2. Retrieve and validate pending user
    const pendingUser = await PendingUser.findOne({
      email: normalizedEmail,
      role,
    });

    if (!pendingUser) {
      return res.status(400).json({
        message: "Invalid verification request.",
      });
    }

    if (
      !pendingUser.verificationCodeExpiresAt ||
      pendingUser.verificationCodeExpiresAt <= new Date()
    ) {
      return res.status(400).json({
        message: "Verification code has expired. Please request a new code.",
      });
    }

    if (pendingUser.verificationAttempts >= MAX_SIGNUP_CODE_ATTEMPTS) {
      return res.status(429).json({
        message: "Allowable attempts exceeded. Please request a new code.",
      });
    }

    const hashedVerificationCode = hashVerificationCode(
      pendingUser._id,
      verificationCode,
    );

    // 3. Handle incorrect verification code
    if (pendingUser.verificationCodeHash !== hashedVerificationCode) {
      await PendingUser.updateOne(
        {
          _id: pendingUser._id,
          verificationCodeHash: pendingUser.verificationCodeHash,
          verificationCodeExpiresAt: { $gt: new Date() },
          verificationAttempts: {
            $lt: MAX_SIGNUP_CODE_ATTEMPTS,
          },
        },
        {
          $inc: { verificationAttempts: 1 },
        },
      );

      return res.status(400).json({
        message: "Invalid verification code.",
      });
    }

    // 4. Start transaction
    const session = await mongoose.startSession();
    let newUser;

    try {
      newUser = await session.withTransaction(async () => {
        const verifiedPendingUser = await PendingUser.findOneAndDelete(
          {
            _id: pendingUser._id,
            verificationCodeHash: hashedVerificationCode,
            verificationCodeExpiresAt: { $gt: new Date() },
            verificationAttempts: {
              $lt: MAX_SIGNUP_CODE_ATTEMPTS,
            },
          },
          { session },
        );

        if (!verifiedPendingUser) {
          return null;
        }

        const [createdUser] = await User.create(
          [
            {
              firstName: verifiedPendingUser.firstName,
              lastName: verifiedPendingUser.lastName,
              email: verifiedPendingUser.email,
              password: verifiedPendingUser.password,
              role: verifiedPendingUser.role,
              isVerified: true,
              termsVersion: verifiedPendingUser.termsVersion,
              termsAcceptedAt: verifiedPendingUser.termsAcceptedAt,
            },
          ],
          { session },
        );

        return createdUser;
      });
    } finally {
      await session.endSession();
    }

    // 5. Handle invalidated verification request
    if (!newUser) {
      return res.status(400).json({
        message:
          "Verification request is no longer valid. Please request a new code.",
      });
    }

    // 6. Generate JWT after successful commit
    const payload = {
      id: newUser._id,
      role: newUser.role,
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: "1d",
    });

    res.cookie("sessionToken", token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge: 1000 * 60 * 60 * 24,
      path: "/",
    });

    // 7. Return response
    return res.status(201).json({
      message: "Account created successfully.",
      user: {
        id: newUser._id,
        firstName: newUser.firstName,
        lastName: newUser.lastName,
        email: newUser.email,
        role: newUser.role,
        isVerified: newUser.isVerified,
      },
    });
  } catch (err) {
    if (err.code === 11000 && err.keyPattern?.email && err.keyPattern?.role) {
      return res.status(409).json({
        message: "An account with this email and role already exists.",
      });
    }

    console.error("Signup verification failed:", err.name, err.code);

    return res.status(500).json({
      message: "Internal server error.",
    });
  }
}

// ======================================================
// RESEND SIGNUP VERIFICATION CODE
// ======================================================

async function resendSignupVerificationCode(req, res) {
  try {
    if (!isValidBody(req.body)) {
      return res.status(400).json({
        message: "Invalid request body.",
      });
    }

    const { email, role } = req.body;

    if (!isValidRole(role)) {
      return res.status(400).json({
        message: "Invalid account type.",
      });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({
        message: "Invalid email address",
      });
    }

    const normalizedEmail = normalizeEmail(email);

    const pendingUser = await PendingUser.findOne({
      email: normalizedEmail,
      role,
    });

    const genericMessage =
      "If a pending signup exists and is eligible for a new verification code, an email will be sent.";

    if (!pendingUser) {
      return res.status(200).json({
        message: genericMessage,
      });
    }

    const verificationCode = generateSixDigitCode();

    const hashedVerificationCode = hashVerificationCode(
      pendingUser._id,
      verificationCode,
    );
    const verificationCodeIssuedAt = new Date();
    const cooldownMs = 60 * 1000;

    const cooldownThreshold = new Date(
      verificationCodeIssuedAt.getTime() - cooldownMs,
    );
    const verificationCodeExpiresAt = new Date(
      verificationCodeIssuedAt.getTime() + 10 * 60 * 1000,
    );

    const updatedPendingUser = await PendingUser.findOneAndUpdate(
      {
        _id: pendingUser._id,
        verificationCodeIssuedAt: { $lte: remainingThreshold },
      },
      {
        $set: {
          verificationCodeIssuedAt,
          verificationCodeHash: hashedVerificationCode,
          verificationCodeExpiresAt,
          verificationAttempts: 0,
        },
      },
      { new: true, runValidators: true },
    );

    if (!updatedPendingUser) {
      return res.status(200).json({ message: genericMessage });
    }
    const info = await sendEmail(
      normalizedEmail,
      "Your New Serv Verification Code",
      `Your new Serv verification code is ${verificationCode}. This code will expire in 10 minutes.`,
      `
        <h2>Verify Your Email</h2>

        <p>You requested a new verification code for your Serv account.</p>

        <p>Your new verification code is:</p>

        <h1>${verificationCode}</h1>

        <p>This code will expire in 10 minutes.</p>

        <p>If you did not request a new verification code, you can ignore this email.</p>

        <p>Thank you,<br>Serv Team</p>
      `,
    );

    if (info.accepted && info.accepted.length > 0) {
      return res.status(200).json({
        message: genericMessage,
      });
    }

    return res.status(500).json({
      message: "Unable to send verification email.",
    });
  } catch (err) {
    console.error(err);

    return res.status(500).json({
      message: "Internal server error.",
    });
  }
}

// ======================================================
// LOGIN
// ======================================================

async function login(req, res) {
  try {
    if (!isValidBody(req.body)) {
      return res.status(400).json({
        message: "Invalid request body.",
      });
    }

    const { email, password, role } = req.body;

    if (!isValidRole(role)) {
      return res.status(400).json({
        message: "Invalid account type.",
      });
    }

    if (!isValidLoginPassword(password)) {
      return res.status(400).json({
        message: "Invalid password.",
      });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({
        message: "Invalid email address.",
      });
    }
    const normalizedEmail = normalizeEmail(email);

    const currentUser = await User.findOne({
      email: normalizedEmail,
      role,
    });

    if (!currentUser) {
      return res.status(401).json({
        message: "Invalid email or password.",
      });
    }

    const isMatch = await bcrypt.compare(password, currentUser.password);

    if (!isMatch) {
      return res.status(401).json({
        message: "Invalid email or password.",
      });
    }

    const payload = {
      id: currentUser._id,
      role: currentUser.role,
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: "1d",
    });

    res.cookie("sessionToken", token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge: 1000 * 60 * 60 * 24,
      path: "/",
    });

    return res.status(200).json({
      message: "User successfully logged in.",
      user: {
        id: currentUser._id,
        firstName: currentUser.firstName,
        lastName: currentUser.lastName,
        email: currentUser.email,
        role: currentUser.role,
        isVerified: currentUser.isVerified,
      },
    });
  } catch (err) {
    console.error(err);

    return res.status(500).json({
      message: "Internal server error.",
    });
  }
}

// ======================================================
// FORGOT PASSWORD
// ======================================================

async function forgotPassword(req, res) {
  try {
    if (!isValidBody(req.body)) {
      return res.status(400).json({
        message: "Invalid request body.",
      });
    }

    const { email, role } = req.body;

    if (!isValidRole(role)) {
      return res.status(400).json({
        message: "Invalid account type.",
      });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({
        message: "Invalid email address.",
      });
    }

    const normalizedEmail = normalizeEmail(email);

    const successMessage =
      "If an account exists with that email, a password reset code has been sent.";

    const existingUser = await User.findOne({
      email: normalizedEmail,
      role,
    });

    if (!existingUser) {
      return res.status(200).json({
        message: successMessage,
      });
    }

    const passwordResetCode = await issuePasswordResetCode(existingUser);

    const info = await sendEmail(
      normalizedEmail,
      "Reset Your Serv Password",
      `Your Serv password reset code is ${passwordResetCode}. This code will expire in 10 minutes.`,
      `
        <h2>Reset Your Password</h2>

        <p>Your password reset code is:</p>

        <h1>${passwordResetCode}</h1>

        <p>This code will expire in 10 minutes.</p>

        <p>If you did not request a password reset, you can ignore this email.</p>

        <p>Thank you,<br>Serv Team</p>
      `,
    );

    if (info.accepted && info.accepted.length > 0) {
      return res.status(200).json({
        message: successMessage,
      });
    }

    return res.status(500).json({
      message: "Unable to send password reset email.",
    });
  } catch (err) {
    console.error(err);

    return res.status(500).json({
      message: "Internal server error.",
    });
  }
}

// ======================================================
// VERIFY PASSWORD RESET CODE
// ======================================================

async function verifyPasswordResetCode(req, res) {
  try {
    if (!isValidBody(req.body)) {
      return res.status(400).json({
        message: "Invalid request body.",
      });
    }

    const { email, role, code } = req.body;

    if (!isValidRole(role)) {
      return res.status(400).json({
        message: "Invalid account type.",
      });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({
        message: "Invalid email address.",
      });
    }

    if (!isValidVerificationCode(code)) {
      return res.status(400).json({
        message: "Invalid verification code format.",
      });
    }

    const normalizedEmail = normalizeEmail(email);

    const user = await User.findOne({
      email: normalizedEmail,
      role,
    });

    if (!user) {
      return res.status(400).json({
        message: "Invalid or expired verification code.",
      });
    }

    // Generate temporary reset authorization
    const resetToken = crypto.randomBytes(32).toString("hex");

    // Verify and consume the code atomically
    const verifiedUser = await User.findOneAndUpdate(
      {
        _id: user._id,
        passwordResetCodeHash: hashVerificationCode(user._id, code),
        passwordResetExpiresAt: {
          $gt: new Date(),
        },
        passwordResetAttempts: {
          $lt: MAX_RESET_CODE_ATTEMPTS,
        },
      },
      {
        $set: {
          passwordResetTokenHash: hashResetToken(resetToken),

          passwordResetTokenExpiresAt: new Date(
            Date.now() + RESET_TOKEN_TTL_MS,
          ),
        },
        $unset: {
          passwordResetCodeHash: "",
          passwordResetExpiresAt: "",
        },
      },
    );

    if (!verifiedUser) {
      // Count incorrect verification attempts
      await User.updateOne(
        {
          _id: user._id,
          passwordResetCodeHash: {
            $exists: true,
            $ne: null,
          },
          passwordResetExpiresAt: {
            $gt: new Date(),
          },
          passwordResetAttempts: {
            $lt: MAX_RESET_CODE_ATTEMPTS,
          },
        },
        {
          $inc: {
            passwordResetAttempts: 1,
          },
        },
      );

      return res.status(400).json({
        message: "Invalid or expired verification code.",
      });
    }

    // Set separate password-reset cookie
    res.cookie("resetToken", resetToken, {
      ...resetCookieOptions,
      maxAge: RESET_TOKEN_TTL_MS,
    });

    return res.status(200).json({
      message: "Password reset code verified successfully.",
    });
  } catch (err) {
    console.error(err);

    return res.status(500).json({
      message: "Internal server error.",
    });
  }
}

// ======================================================
// RESEND PASSWORD RESET CODE
// ======================================================

async function resendPasswordResetCode(req, res) {
  try {
    if (!isValidBody(req.body)) {
      return res.status(400).json({
        message: "Invalid request body.",
      });
    }

    const { email, role } = req.body;

    if (!isValidRole(role)) {
      return res.status(400).json({
        message: "Invalid account type.",
      });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({
        message: "Invalid email address.",
      });
    }
    const normalizedEmail = normalizeEmail(email);

    const successMessage =
      "If an account exists with that email, a new password reset code has been sent.";

    const user = await User.findOne({
      email: normalizedEmail,
      role,
    });

    if (!user) {
      return res.status(200).json({
        message: successMessage,
      });
    }

    const passwordResetCode = await issuePasswordResetCode(user);

    const info = await sendEmail(
      normalizedEmail,
      "Your New Serv Password Reset Code",
      `Your new Serv password reset code is ${passwordResetCode}. This code will expire in 10 minutes.`,
      `
        <h2>Reset Your Password</h2>

        <p>You requested a new password reset code for your Serv account.</p>

        <p>Your new reset code is:</p>

        <h1>${passwordResetCode}</h1>

        <p>This code will expire in 10 minutes.</p>

        <p>If you did not request this, you can ignore this email.</p>

        <p>Thank you,<br>Serv Team</p>
      `,
    );

    if (info.accepted && info.accepted.length > 0) {
      return res.status(200).json({
        message: successMessage,
      });
    }

    return res.status(500).json({
      message: "Unable to send verification email.",
    });
  } catch (err) {
    console.error(err);

    return res.status(500).json({
      message: "Internal server error.",
    });
  }
}

// ======================================================
// RESET PASSWORD
// ======================================================

async function resetPassword(req, res) {
  try {
    if (!isValidBody(req.body)) {
      return res.status(400).json({
        message: "Invalid request body.",
      });
    }

    const { newPassword } = req.body;
    const resetToken = req.cookies?.resetToken;

    if (typeof resetToken !== "string" || !/^[a-f0-9]{64}$/.test(resetToken)) {
      return res.status(401).json({
        message: "Password reset authorization required.",
      });
    }

    if (!isValidPassword(newPassword)) {
      return res.status(400).json({
        message:
          "Password must be at least 8 characters and cannot exceed the maximum supported length.",
      });
    }

    const tokenHash = hashResetToken(resetToken);

    const resetUser = await User.findOne({
      passwordResetTokenHash: tokenHash,
      passwordResetTokenExpiresAt: {
        $gt: new Date(),
      },
    });

    if (!resetUser) {
      return res.status(401).json({
        message: "Invalid or expired reset token.",
      });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 12);

    // Atomically change password and consume reset token
    const updatedUser = await User.findOneAndUpdate(
      {
        _id: resetUser._id,
        passwordResetTokenHash: tokenHash,
        passwordResetTokenExpiresAt: {
          $gt: new Date(),
        },
      },
      {
        $set: {
          password: hashedPassword,
        },
        $unset: {
          passwordResetTokenHash: "",
          passwordResetTokenExpiresAt: "",
          passwordResetCodeHash: "",
          passwordResetExpiresAt: "",
        },
      },
    );

    if (!updatedUser) {
      return res.status(401).json({
        message: "Invalid or expired reset token.",
      });
    }

    // Remove temporary reset cookie
    res.clearCookie("resetToken", resetCookieOptions);

    return res.status(200).json({
      message: "Password changed successfully.",
    });
  } catch (err) {
    console.error(err);

    return res.status(500).json({
      message: "Internal server error.",
    });
  }
}

// ======================================================
// GET CURRENT LOGGED-IN USER
// ======================================================

async function getCurrentUser(req, res) {
  try {
    const user = await User.findById(req.user.id).select(
      "-password " +
        "-passwordResetCode " +
        "-passwordResetVerified " +
        "-passwordResetCodeHash " +
        "-passwordResetExpiresAt " +
        "-passwordResetAttempts " +
        "-passwordResetTokenHash " +
        "-passwordResetTokenExpiresAt",
    );

    if (!user) {
      return res.status(404).json({
        message: "User not found.",
      });
    }

    return res.status(200).json({
      user,
    });
  } catch (err) {
    console.error(err);

    return res.status(500).json({
      message: "Internal server error.",
    });
  }
}

// ======================================================
// LOG OUT
// ======================================================

async function logout(req, res) {
  res.clearCookie("sessionToken", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
  });

  return res.status(200).json({
    message: "Logged out successfully.",
  });
}

// ======================================================
// EXPORTS
// ======================================================

module.exports = {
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
};
