const { Ratelimit } = require("@upstash/ratelimit");
const redis = require("./redis");

const loginIpLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(100, "15 m"),
  prefix: "serv:login:ip",
});


const loginAccountLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(10, "15 m"),
  prefix: "serv:login:account",
});

const signupIpLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(20, "60 m"),
  prefix: "serv:singup:ip",
});


const resendVerificationLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(3, "15 m"),
  prefix: "serv:verification",
});

const forgotPasswordLimiter = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(5, "15 m"),
  prefix: "serv:forgot:password",
});

module.exports = {loginAccountLimiter, loginIpLimiter, signupIpLimiter, resendVerificationLimiter, forgotPasswordLimiter}