
const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// Validate request body
function isValidBody(body) {
  return body !== null && typeof body === "object" && !Array.isArray(body);
}

// Validate first and last names
function isValidName(name) {
  return typeof name === "string" && name.trim().length > 0 && name.trim().length <= 50;
}

// Validate email address
function isValidEmail(email) {
  return typeof email === "string" && email.trim().length <= 254 && emailRegex.test(email.trim());
}

// Validate password when creating or resetting
function isValidPassword(password) {
  return typeof password === "string" && password.length >= 8 && Buffer.byteLength(password, "utf8") <= 72;
}

// Validate password during login
function isValidLoginPassword(password) {
  return typeof password === "string" && password.length > 0;
}

// Validate account role
function isValidRole(role) {
  return role === "customer" || role === "provider";
}

function isValidVerificationCode(code) {
  return typeof code === "string" && /^\d{6}$/.test(code);
}

// Normalize email before database queries
function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

module.exports = {
  isValidBody,
  isValidName,
  isValidEmail,
  isValidPassword,
  isValidLoginPassword,
  isValidRole,
  normalizeEmail,
  isValidVerificationCode,
};
