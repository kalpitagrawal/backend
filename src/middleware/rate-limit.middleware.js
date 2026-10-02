import rateLimit from "express-rate-limit";

export const loginLimiter =
    rateLimit({
        windowMs:
            15 * 60 * 1000,

        max: 5,

        standardHeaders: true,

        legacyHeaders: false,

        message: {
            error:
                "Too many login attempts. Try again later.",
        },
    });

export const passwordResetLimiter =
    rateLimit({
        windowMs:
            15 * 60 * 1000,

        max: 5,

        standardHeaders: true,

        legacyHeaders: false,

        message: {
            error:
                "Too many password reset attempts. Try again later.",
        },
    });


export const emailVerificationLimiter =
    rateLimit({
        windowMs:
            15 * 60 * 1000,

        max: 5,

        standardHeaders: true,

        legacyHeaders: false,

        message: {
            error:
                "Too many verification attempts. Try again later.",
        },
    });