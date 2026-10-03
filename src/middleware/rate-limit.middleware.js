import rateLimit from "express-rate-limit";

const isProd = process.env.NODE_ENV === "production";

const makeLimiter = ({ prodMax, message, skipSuccessfulRequests = false }) =>
    rateLimit({
        windowMs: 15 * 60 * 1000,
        limit: isProd ? prodMax : 100,
        standardHeaders: true,
        legacyHeaders: false,
        skipSuccessfulRequests,
        message: { error: message },
    });

export const loginLimiter = makeLimiter({
    prodMax: 5,
    skipSuccessfulRequests: true,
    message: "Too many login attempts. Try again later.",
});
export const registerLimiter = makeLimiter({
    prodMax: 10,
    message: "Too many signup attempts. Try again later.",
});
export const emailVerificationLimiter = makeLimiter({
    prodMax: 5,
    message: "Too many verification attempts. Try again later.",
});
export const resendVerificationLimiter = makeLimiter({
    prodMax: 3,
    message: "Too many resend requests. Try again later.",
});
export const passwordResetLimiter = makeLimiter({
    prodMax: 5,
    message: "Too many password reset attempts. Try again later.",
});