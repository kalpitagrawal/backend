import express from 'express';
import {
    register,
    login,
    getMe,
    refresh,
    logout
} from '../controllers/auth.controller.js';
import {
    requireAuth,
} from "../middleware/auth.middleware.js";

import {
    loginLimiter,
} from "../middleware/rate-limit.middleware.js";

const router = express.Router();

router.post("/register", register);
router.post("/login",loginLimiter, login);
router.get("/me", requireAuth, getMe);
router.post("/refresh", refresh);
router.post("/logout", logout);

export default router;