import express from 'express';
import {
    register,
    login,
    getMe,
    refresh,
    logout,

    verifyEmail,
    forgotPassword,
    resetPassword,
    resendVerification,

    changePassword,

    getSessions,
    revokeSession,
} from '../controllers/auth.controller.js';
import {
    requireAuth,
} from "../middleware/auth.middleware.js";

import {
    registerLimiter,
    loginLimiter,
    resendVerificationLimiter,
    emailVerificationLimiter,
    passwordResetLimiter,
} from "../middleware/rate-limit.middleware.js";

const router = express.Router();

router.post(
    "/register",
    registerLimiter,
    register
);
router.post(
    "/login",
    loginLimiter,
    login
);
router.post(
    "/refresh",
    refresh
);
router.post(
    "/logout",
    logout
);


router.post(
    "/verify-email",
    emailVerificationLimiter,
    verifyEmail
);
router.post(
    "/resend-verification",
    resendVerificationLimiter,
    resendVerification
);
router.post(
    "/forgot-password",
    passwordResetLimiter,
    forgotPassword
);
router.post(
    "/reset-password",
    passwordResetLimiter,
    resetPassword
);


router.get(
    "/me",
    requireAuth,
    getMe
);
router.post(
    "/change-password",
    requireAuth,
    changePassword
);


router.get(
    "/sessions",
    requireAuth,
    getSessions
);
router.delete(
    "/sessions/:sessionId",
    requireAuth,
    revokeSession
);


export default router;