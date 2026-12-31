require("dotenv").config();

const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const crypto = require("node:crypto");
const mongoose = require("mongoose");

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

// ======================================================
// AUTHENTICATION CONFIGURATION
// ======================================================

const CURRENT_TERMS_VERSION = "1.0";
const BCRYPT_SALT_ROUNDS = 12;

const MINUTE_MS = 60 * 1000;

// Verification code settings
const CODE_RESEND_COOLDOWN_MS = MINUTE_MS;
const CODE_TTL_MINUTES = 10;
const CODE_TTL_MS = CODE_TTL_MINUTES * MINUTE_MS;
const MAX_CODE_ATTEMPTS = 5;

// Reset authorization and session lifetimes
const RESET_TOKEN_TTL_MS = 10 * MINUTE_MS;
const SESSION_TTL_MS = 24 * 60 * MINUTE_MS;

// Generic verification responses
const SIGNUP_GENERIC_MESSAGE =
  "If a pending signup exists and is eligible for a new verification code, an email will be sent.";

const PASSWORD_RESET_GENERIC_MESSAGE =
  "If an account exists and is eligible for a new password reset code, an email will be sent.";

const AUTH_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  path: "/",
};

// ======================================================
// SHARED AUTHENTICATION HELPERS
// ======================================================

// Generate a JWT and keep its lifetime synchronized with the session cookie.
function setSessionCookie(res, user) {
  const token = jwt.sign(
    {
      id: user._id,
      role: user.role,
      tokenVersion: user.tokenVersion,
    },
    process.env.JWT_SECRET,
    {
      expiresIn: SESSION_TTL_MS / 1000,
      algorithm: "HS256",
    },
  );

  res.cookie("sessionToken", token, {
    ...AUTH_COOKIE_OPTIONS,
    maxAge: SESSION_TTL_MS,
  });
}

// Return only the account fields intended for signup and login responses.
function toPublicUser(user) {
  return {
    id: user._id,
    firstName: user.firstName,
    lastName: user.lastName,
    email: user.email,
    role: user.role,
    isVerified: user.isVerified,
  };
}

// Generate a cryptographically secure 6-digit code.
function generateSixDigitCode() {
  return crypto.randomInt(100000, 1000000).toString();
}

// Hash signup and reset codes using a secret key and the user ID.
function hashVerificationCode(userId, code) {
  return crypto
    .createHmac("sha256", process.env.RESET_CODE_SECRET)
    .update(`${userId}:${code}`)
    .digest("hex");
}

// Hash the reset token before storing it in the database.
function hashResetToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

// Calculate the issue time, expiry and cooldown threshold from the same timestamp.
function getCodeTimestamps() {
  const issuedAt = new Date();

  return {
    issuedAt,
    expiresAt: new Date(issuedAt.getTime() + CODE_TTL_MS),
    cooldownThreshold: new Date(issuedAt.getTime() - CODE_RESEND_COOLDOWN_MS),
  };
}

// Prepare a verification code and its associated hash and timestamps.
function prepareVerificationCode(userId) {
  const code = generateSixDigitCode();

  return {
    code,
    codeHash: hashVerificationCode(userId, code),
    ...getCodeTimestamps(),
  };
}

async function issuePasswordResetCode(user) {
  // Prepare a fresh reset code, expiry and attempt counter.
  const {
    code,
    codeHash: passwordResetCodeHash,
    issuedAt,
    expiresAt,
    cooldownThreshold,
  } = prepareVerificationCode(user._id);

  const passwordResetAttempts = 0;

  // Invalidate previous reset authorization.
  const passwordResetTokenHash = null;
  const passwordResetTokenExpiresAt = null;

  const currentUser = await User.findOneAndUpdate(
    {
      _id: user._id,
      $or: [
        { passwordResetCodeIssuedAt: null },
        { passwordResetCodeIssuedAt: { $lte: cooldownThreshold } },
      ],
    },
    {
      passwordResetCodeHash,
      passwordResetExpiresAt: expiresAt,
      passwordResetCodeIssuedAt: issuedAt,
      passwordResetAttempts,
      passwordResetTokenHash,
      passwordResetTokenExpiresAt,
    },
    {
      runValidators: true,
    },
  );

  if (!currentUser) {
    return null;
  }

  return code;
}

// ======================================================
// SIGNUP
// ======================================================

async function startSignup(req, res) {
  try {
    // Validate all signup details before database writes or password hashing.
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

    // Normalize account details consistently before lookup and storage.
    const normalizedEmail = normalizeEmail(email);
    const normalizedFirstName = firstName.trim();
    const normalizedLastName = lastName.trim();

    // Reject an already-registered email and role before changing a pending signup.
    const existingUser = await User.findOne({
      email: normalizedEmail,
      role,
    });

    if (existingUser) {
      return res.status(409).json({
        message: `A ${role} account with this email already exists. Please log in instead.`,
      });
    }

    const existingPendingUser = await PendingUser.findOne({
      email: normalizedEmail,
      role,
    });

    // Perform an early cooldown check to avoid unnecessary password hashing.
    if (existingPendingUser?.verificationCodeIssuedAt) {
      const cooldownEndsAt =
        existingPendingUser.verificationCodeIssuedAt.getTime() +
        CODE_RESEND_COOLDOWN_MS;

      const remainingMs = cooldownEndsAt - Date.now();

      if (remainingMs > 0) {
        const secondsLeft = Math.ceil(remainingMs / 1000);

        return res.status(429).json({
          message: `A verification code has already been sent. Please wait ${secondsLeft} seconds before requesting a new one.`,
        });
      }
    }

    // Prepare the hashed password, verification code and timestamps for either signup path.
    const hashPassword = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

    // Reserve an ID for a new pending user so its code hash is tied to the correct document.
    const pendingUserId =
      existingPendingUser?._id ?? new mongoose.Types.ObjectId();

    const {
      code: verificationCode,
      codeHash: hashedVerificationCode,
      issuedAt: verificationCodeIssuedAt,
      expiresAt: verificationCodeExpiresAt,
      cooldownThreshold,
    } = prepareVerificationCode(pendingUserId);

    if (existingPendingUser) {
      // Recheck the cooldown atomically to prevent concurrent code issuance.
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
      // Create a pending record when there is no existing signup.
      const pendingUser = new PendingUser({
        _id: pendingUserId,
        firstName: normalizedFirstName,
        lastName: normalizedLastName,
        email: normalizedEmail,
        password: hashPassword,
        role,
        termsVersion: CURRENT_TERMS_VERSION,
        termsAcceptedAt: new Date(),
        verificationCodeHash: hashedVerificationCode,
        verificationCodeExpiresAt,
        verificationCodeIssuedAt,
        verificationAttempts: 0,
      });

      await pendingUser.save();
    }

    // Send the verification email only after a successful database write.
    const info = await sendEmail(
      normalizedEmail,
      "Verify Your Serv Email",
      `Your Serv verification code is ${verificationCode}. This code will expire in ${CODE_TTL_MINUTES} minutes.`,
      `
        <h2>Verify Your Email</h2>

        <p>Thank you for signing up for Serv.</p>

        <p>Your verification code is:</p>

        <h1>${verificationCode}</h1>

        <p>This code will expire in ${CODE_TTL_MINUTES} minutes.</p>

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
    // Handle duplicate-key errors caused by simultaneous first-time signup requests.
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
    // Validate the email, account role and verification code format.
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

    // Retrieve the pending signup and reject missing, expired or exhausted codes.
    const normalizedEmail = normalizeEmail(email);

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

    if (pendingUser.verificationAttempts >= MAX_CODE_ATTEMPTS) {
      return res.status(429).json({
        message: "Allowable attempts exceeded. Please request a new code.",
      });
    }

    const hashedVerificationCode = hashVerificationCode(
      pendingUser._id,
      verificationCode,
    );

    // Increment failed attempts only if the same verification code is still active.
    if (pendingUser.verificationCodeHash !== hashedVerificationCode) {
      await PendingUser.updateOne(
        {
          _id: pendingUser._id,
          verificationCodeHash: pendingUser.verificationCodeHash,
          verificationCodeIssuedAt: pendingUser.verificationCodeIssuedAt,
          verificationCodeExpiresAt: { $gt: new Date() },
          verificationAttempts: {
            $lt: MAX_CODE_ATTEMPTS,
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

    // Consume the pending signup and create the account in a single transaction.
    const session = await mongoose.startSession();
    let newUser;

    try {
      newUser = await session.withTransaction(async () => {
        // Recheck the hash, expiry and attempts before consuming the pending record.
        const verifiedPendingUser = await PendingUser.findOneAndDelete(
          {
            _id: pendingUser._id,
            verificationCodeHash: hashedVerificationCode,
            verificationCodeIssuedAt: pendingUser.verificationCodeIssuedAt,
            verificationCodeExpiresAt: { $gt: new Date() },
            verificationAttempts: {
              $lt: MAX_CODE_ATTEMPTS,
            },
          },
          { session },
        );

        if (!verifiedPendingUser) {
          return null;
        }

        // Create the registered account using the consumed pending user's information.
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

    if (!newUser) {
      return res.status(400).json({
        message:
          "Verification request is no longer valid. Please request a new code.",
      });
    }

    // Establish the authenticated session only after the transaction commits.
    setSessionCookie(res, newUser);

    return res.status(201).json({
      message: "Account created successfully.",
      user: toPublicUser(newUser),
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
    // Validate the requested account identity before attempting a resend.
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

    // Use a consistent response for missing, ineligible and successfully updated signups.
    if (!pendingUser) {
      return res.status(200).json({
        message: SIGNUP_GENERIC_MESSAGE,
      });
    }

    // Prepare a replacement code, cooldown threshold and expiry before updating the database.
    const {
      code: verificationCode,
      codeHash: hashedVerificationCode,
      issuedAt: verificationCodeIssuedAt,
      expiresAt: verificationCodeExpiresAt,
      cooldownThreshold,
    } = prepareVerificationCode(pendingUser._id);

    // Replace the verification code only if the previous issue time satisfies the cooldown.
    const updatedPendingUser = await PendingUser.findOneAndUpdate(
      {
        _id: pendingUser._id,
        verificationCodeIssuedAt: {
          $lte: cooldownThreshold,
        },
      },
      {
        $set: {
          verificationCodeIssuedAt,
          verificationCodeHash: hashedVerificationCode,
          verificationCodeExpiresAt,
          verificationAttempts: 0,
        },
      },
      {
        new: true,
        runValidators: true,
      },
    );

    if (!updatedPendingUser) {
      return res.status(200).json({
        message: SIGNUP_GENERIC_MESSAGE,
      });
    }

    // Send the replacement code only after the atomic cooldown check succeeds.
    const info = await sendEmail(
      normalizedEmail,
      "Your New Serv Verification Code",
      `Your new Serv verification code is ${verificationCode}. This code will expire in ${CODE_TTL_MINUTES} minutes.`,
      `
        <h2>Verify Your Email</h2>

        <p>You requested a new verification code for your Serv account.</p>

        <p>Your new verification code is:</p>

        <h1>${verificationCode}</h1>

        <p>This code will expire in ${CODE_TTL_MINUTES} minutes.</p>

        <p>If you did not request a new verification code, you can ignore this email.</p>

        <p>Thank you,<br>Serv Team</p>
      `,
    );

    if (info.accepted && info.accepted.length > 0) {
      return res.status(200).json({
        message: SIGNUP_GENERIC_MESSAGE,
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
    // Validate the login credentials before querying the account.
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

    // Retrieve the account and verify the submitted password.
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

    // Establish an authenticated session only after validating the credentials.
    setSessionCookie(res, currentUser);

    return res.status(200).json({
      message: "User successfully logged in.",
      user: toPublicUser(currentUser),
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
    // Validate the account identity before requesting a reset.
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

    // Keep the success response consistent whether or not an account exists.
    const existingUser = await User.findOne({
      email: normalizedEmail,
      role,
    });

    if (!existingUser) {
      return res.status(200).json({
        message: PASSWORD_RESET_GENERIC_MESSAGE,
      });
    }

    // Persist the new reset code before emailing it to the account.
    const passwordResetCode = await issuePasswordResetCode(existingUser);

    // Skip email delivery if the atomic cooldown check prevents code issuance.
    if (!passwordResetCode) {
      return res.status(200).json({
        message: PASSWORD_RESET_GENERIC_MESSAGE,
      });
    }

    const info = await sendEmail(
      normalizedEmail,
      "Reset Your Serv Password",
      `Your Serv password reset code is ${passwordResetCode}. This code will expire in ${CODE_TTL_MINUTES} minutes.`,
      `
        <h2>Reset Your Password</h2>

        <p>Your password reset code is:</p>

        <h1>${passwordResetCode}</h1>

        <p>This code will expire in ${CODE_TTL_MINUTES} minutes.</p>

        <p>If you did not request a password reset, you can ignore this email.</p>

        <p>Thank you,<br>Serv Team</p>
      `,
    );

    if (info.accepted && info.accepted.length > 0) {
      return res.status(200).json({
        message: PASSWORD_RESET_GENERIC_MESSAGE,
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
    // Validate the account identity and reset code format.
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

    // Retrieve the account using its normalized identity.
    const normalizedEmail = normalizeEmail(email);

    const user = await User.findOne({
      email: normalizedEmail,
      role,
    });

    // Reject missing accounts and missing, expired or exhausted reset codes.
    if (
      !user ||
      !user.passwordResetCodeHash ||
      !user.passwordResetCodeIssuedAt ||
      !user.passwordResetExpiresAt ||
      user.passwordResetExpiresAt <= new Date() ||
      user.passwordResetAttempts >= MAX_CODE_ATTEMPTS
    ) {
      return res.status(400).json({
        message: "Invalid or expired verification code.",
      });
    }

    // Hash the submitted verification code.
    const hashedCode = hashVerificationCode(user._id, code);

    // Increment failed attempts only if the original code is still active.
    if (user.passwordResetCodeHash !== hashedCode) {
      await User.updateOne(
        {
          _id: user._id,
          passwordResetCodeHash: user.passwordResetCodeHash,
          passwordResetCodeIssuedAt: user.passwordResetCodeIssuedAt,
          passwordResetExpiresAt: {
            $gt: new Date(),
          },
          passwordResetAttempts: {
            $lt: MAX_CODE_ATTEMPTS,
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

    // Generate a temporary token that authorizes the password reset.
    const resetToken = crypto.randomBytes(32).toString("hex");

    // Atomically consume the original verification code and create reset authorization.
    const verifiedUser = await User.findOneAndUpdate(
      {
        _id: user._id,
        passwordResetCodeHash: hashedCode,
        passwordResetCodeIssuedAt: user.passwordResetCodeIssuedAt,
        passwordResetExpiresAt: {
          $gt: new Date(),
        },
        passwordResetAttempts: {
          $lt: MAX_CODE_ATTEMPTS,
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

    // Reject verification if the code was replaced, consumed,
    // expired or exhausted before the atomic update.
    if (!verifiedUser) {
      return res.status(400).json({
        message: "Invalid or expired verification code.",
      });
    }

    // Store temporary reset authorization in an HTTP-only cookie.
    res.cookie("resetToken", resetToken, {
      ...AUTH_COOKIE_OPTIONS,
      maxAge: RESET_TOKEN_TTL_MS,
    });

    return res.status(200).json({
      message: "Password reset code verified successfully.",
    });
  } catch (err) {
    console.error("Password reset verification failed:", err.name, err.code);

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
    // Validate the account identity before requesting a replacement reset code.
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

    const user = await User.findOne({
      email: normalizedEmail,
      role,
    });

    if (!user) {
      return res.status(200).json({
        message: PASSWORD_RESET_GENERIC_MESSAGE,
      });
    }

    // Store a replacement reset code and invalidate previous reset authorization.
    const passwordResetCode = await issuePasswordResetCode(user);

    if (!passwordResetCode) {
      return res.status(200).json({ message: PASSWORD_RESET_GENERIC_MESSAGE });
    }

    const info = await sendEmail(
      normalizedEmail,
      "Your New Serv Password Reset Code",
      `Your new Serv password reset code is ${passwordResetCode}. This code will expire in ${CODE_TTL_MINUTES} minutes.`,
      `
        <h2>Reset Your Password</h2>

        <p>You requested a new password reset code for your Serv account.</p>

        <p>Your new reset code is:</p>

        <h1>${passwordResetCode}</h1>

        <p>This code will expire in ${CODE_TTL_MINUTES} minutes.</p>

        <p>If you did not request this, you can ignore this email.</p>

        <p>Thank you,<br>Serv Team</p>
      `,
    );

    if (info.accepted && info.accepted.length > 0) {
      return res.status(200).json({
        message: PASSWORD_RESET_GENERIC_MESSAGE,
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
    // Validate the request body, temporary reset cookie and new password.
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

    // Retrieve the account associated with a valid, unexpired reset token.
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

    // Hash the new password before the atomic update rechecks authorization.
    const hashedPassword = await bcrypt.hash(newPassword, BCRYPT_SALT_ROUNDS);

    // Recheck the reset token, update the password and consume authorization atomically.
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
        $inc: {
          tokenVersion: 1,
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

    // Clear reset authorization and the current browser session.
    res.clearCookie("resetToken", AUTH_COOKIE_OPTIONS);
    res.clearCookie("sessionToken", AUTH_COOKIE_OPTIONS);

    return res.status(200).json({
      message: "Password changed successfully. Please log in again.",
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
    // Retrieve the authenticated user while excluding credential and reset fields.
    const user = await User.findById(req.user.id).select(
      "-password " +
        "-passwordResetCode " +
        "-passwordResetVerified " +
        "-passwordResetCodeHash " +
        "-passwordResetExpiresAt " +
        "-passwordResetAttempts " +
        "-passwordResetTokenHash " +
        "-passwordResetCodeIssuedAt " +
        "-tokenVersion " +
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
// LOGOUT
// ======================================================

async function logout(req, res) {
  // Clear the session cookie using the same options used when issuing it.
  res.clearCookie("sessionToken", AUTH_COOKIE_OPTIONS);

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
