const safeMethods = new Set(["GET", "HEAD", "OPTIONS"]);
const frontendOrigin = process.env.FRONTEND_ORIGIN;

 if (!frontendOrigin) {
  throw new Error("FRONTEND_ORIGIN environment variable is required");
} 


function csrfProtection(req, res, next) {

  
  if (safeMethods.has(req.method)) {
    return next();
  }
  const origin = req.get("Origin");

  

  if (origin === frontendOrigin) {
    return next();
  }

  return res.status(403).json({
    message: "Forbidden",
  });
}

module.exports = csrfProtection;
