import express from 'express';
import {
    register,
    login,
    getMe,
    refresh,
    logout,

    verifyEmail,
} from '../controllers/auth.controller.js';
import {
    requireAuth,
} from "../middleware/auth.middleware.js";

import {
    loginLimiter,
    emailVerificationLimiter
} from "../middleware/rate-limit.middleware.js";

const router = express.Router();

router.post(
    "/register",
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


router.get(
    "/me",
    requireAuth,
    getMe
);


export default router;