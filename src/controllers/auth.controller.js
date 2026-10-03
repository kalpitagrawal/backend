import bcrypt from 'bcryptjs';
import jwt from "jsonwebtoken";
import crypto from "crypto";
import { z } from 'zod';

import User from '../models/User.js';
import Session from '../models/Session.js';
import AccountToken from '../models/AccountToken.js';

import {
    generateAccountToken,
    hashToken,
} from '../utils/account-token.js';
import {
    sendVerificationEmail,
    sendPasswordResetEmail,
} from '../services/email.service.js';
import {
    recordSecurityEvent,
} from "../services/security.service.js";

const registerSchema = z.object({
    email: z.string().email(),
    password: z.string().min(8).max(72),
});

const loginSchema = z.object({
    email: z.string().email(),
    password: z.string().min(1),
});

const DUMMY_HASH = bcrypt.hashSync("dummy-password", 12);
const sendInBackground = (promise, label) =>
    promise.catch((err) =>
        console.error(`${label} email failed:`, err.code, err.message)
    );
const REFRESH_TOKEN_DAYS = 7;

const refreshTokenMaxAge =
    REFRESH_TOKEN_DAYS *
    24 *
    60 *
    60 *
    1000;

const refreshCookieOptions = {
    httpOnly: true,

    secure:
        process.env.NODE_ENV === "production",

    sameSite: "strict",

    path: "/api/auth",

    maxAge: refreshTokenMaxAge,
};

export const register = async (req, res, next) => {
    try {
        const { email, password } = registerSchema.parse(req.body);

        const normalizedEmail =
            email.trim().toLowerCase();

        const existingUser = await User.findOne({ email: normalizedEmail });
        if (existingUser) {
            return res.status(409).json({
                error: "Email already in use",
            })
        }

        const passwordHash = await bcrypt.hash(password, 12);

        const user = await User.create({
            email: normalizedEmail,
            passwordHash,
        })

        const {
            rawToken,
            tokenHash,
        } = generateAccountToken();

        await AccountToken.create({
            userId: user._id,
            tokenHash,
            type: "email_verification",
            expiresAt: 
                new Date(
                    Date.now() +
                    24 * 60 * 60 * 1000
                ),
        });

        sendInBackground(
            sendVerificationEmail(user.email, rawToken),
            "Verification"
        );

        return res.status(201).json({
            id: user.id,
            email: user.email,
        })
    } catch (error) {
        if (error.code === 11000) {
            return res.status(409).json({ error: "Email already in use" });
        }
        next(error);
    }
};

export const resendVerification = async (req, res, next) => {
    try {
        const { email } = z
            .object({ email: z.string().email() })
            .parse(req.body);

        const user = await User.findOne({
            email: email.trim().toLowerCase(),
        });

        if (user && !user.emailVerifiedAt) {
            await AccountToken.updateMany(
                { userId: user._id, type: "email_verification", usedAt: null },
                { $set: { usedAt: new Date() } }
            );

            const { rawToken, tokenHash } = generateAccountToken();

            await AccountToken.create({
                userId: user._id,
                tokenHash,
                type: "email_verification",
                expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
            });

            sendInBackground(
                sendVerificationEmail(user.email, rawToken),
                "Verification"
            );
        }

        return res.json({
            message:
                "If the account exists and is not verified, a new verification email has been sent.",
        });
    } catch (error) {
        next(error);
    }
};

export const verifyEmail = async (req, res, next) => {
    try {
        const schema = z.object({
            token: z.string().min(1),
        });

        const { token } =
            schema.parse(req.body);

        const tokenHash =
            crypto
                .createHash("sha256")
                .update(token)
                .digest("hex");

        const accountToken =
            await AccountToken.findOne({
                tokenHash,
                type: "email_verification",
                usedAt: null,
            });

        if (!accountToken) {
            return res.status(400).json({
                error:
                    "Invalid or expired verification token",
            });
        }

        if (
            accountToken.expiresAt <=
            new Date()
        ) {
            return res.status(400).json({
                error:
                    "Invalid or expired verification token",
            });
        }

        const user =
            await User.findById(
                accountToken.userId
            );

        if (!user) {
            return res.status(400).json({
                error:
                    "Invalid or expired verification token",
            });
        }

        user.emailVerifiedAt =
            new Date();

        await user.save();

        accountToken.usedAt =
            new Date();

        await accountToken.save();

        await recordSecurityEvent({
            userId: user._id,
            type: "EMAIL_VERIFIED",
            req,
        });

        return res.json({
            message:
                "Email verified successfully",
        });

    } catch (error) {
        next(error);
    }
};

export const forgotPassword = async (req, res, next) => {
    try {
        const schema = z.object({
            email: z.string().email(),
        });

        const { email } =
            schema.parse(req.body);

        const normalizedEmail =
            email.trim().toLowerCase();

        const user =
            await User.findOne({
                email: normalizedEmail,
            });

        if (!user) {
            return res.json({
                message:
                    "If the account exists, a password reset email has been sent.",
            });
        }

        await AccountToken.updateMany(
            {
                userId: user._id,
                type: "password_reset",
                usedAt: null,
            },
            {
                $set: {
                    usedAt: new Date(),
                },
            }
        );

        const {
            rawToken,
            tokenHash,
        } =
            generateAccountToken();

        await AccountToken.create({
            userId: user._id,

            tokenHash,

            type:
                "password_reset",

            expiresAt:
                new Date(
                    Date.now() +
                    15 * 60 * 1000
                ),
        });

        sendInBackground(
            sendPasswordResetEmail(user.email, rawToken),
            "Reset"
        );

        return res.json({
            message:
                "If the account exists, a password reset email has been sent.",
        });

    } catch (error) {
        next(error);
    }
};

export const resetPassword = async (
    req,
    res,
    next
) => {
    try {
        const schema = z.object({
            token: z.string().min(1),

            password:
                z.string()
                    .min(8)
                    .max(72),
        });

        const {
            token,
            password,
        } = schema.parse(req.body);

        const tokenHash =
            crypto
                .createHash("sha256")
                .update(token)
                .digest("hex");

        const accountToken =
            await AccountToken.findOne({
                tokenHash,
                type: "password_reset",
                usedAt: null,
            });

        if (!accountToken) {
            return res.status(400).json({
                error:
                    "Invalid or expired reset token",
            });
        }

        if (
            accountToken.expiresAt <=
            new Date()
        ) {
            return res.status(400).json({
                error:
                    "Invalid or expired reset token",
            });
        }

        const user =
            await User.findById(
                accountToken.userId
            );

        if (!user) {
            return res.status(400).json({
                error:
                    "Invalid or expired reset token",
            });
        }

        const passwordHash =
            await bcrypt.hash(
                password,
                12
            );

        user.passwordHash =
            passwordHash;
        
        if (!user.emailVerifiedAt) user.emailVerifiedAt = new Date();

        await user.save();


        /*
         * Password changed.
         *
         * Therefore every existing
         * refresh session becomes
         * untrusted.
         */
        await Session.updateMany(
            {
                userId: user._id,
                revokedAt: null,
            },
            {
                $set: {
                    revokedAt:
                        new Date(),
                },
            }
        );


        accountToken.usedAt =
            new Date();

        await accountToken.save();
        await recordSecurityEvent({
            userId: user._id,
            type: "PASSWORD_RESET",
            req,
        });

        return res.json({
            message:
                "Password reset successfully",
        });

    } catch (error) {
        next(error);
    }
};

export const changePassword = async (
    req,
    res,
    next
) => {
    try {
        const schema = z.object({
            currentPassword:
                z.string().min(1),

            newPassword:
                z.string()
                    .min(8)
                    .max(72),
        });

        const {
            currentPassword,
            newPassword,
        } = schema.parse(req.body);

        const user =
            await User.findById(
                req.user.sub
            );

        if (!user) {
            return res.status(404).json({
                error:
                    "User not found",
            });
        }

        const valid =
            await bcrypt.compare(
                currentPassword,
                user.passwordHash
            );

        if (!valid) {
            return res.status(401).json({
                error:
                    "Current password is incorrect",
            });
        }

        user.passwordHash =
            await bcrypt.hash(
                newPassword,
                12
            );

        await user.save();

        await Session.updateMany(
            {
                userId: user._id,

                revokedAt: null,
            },
            {
                $set: {
                    revokedAt:
                        new Date(),
                },
            }
        );

        await recordSecurityEvent({
            userId: user._id,

            type:
                "PASSWORD_CHANGED",

            req,
        });

        return res.json({
            message:
                "Password changed successfully",
        });

    } catch (error) {
        next(error);
    }
};

export const login = async (req, res, next) => {
    try {
        const { email, password } = loginSchema.parse(req.body);

        const normalizedEmail =
            email.trim().toLowerCase();

        const user = await User.findOne({ email: normalizedEmail });
        if (!user) {
            await bcrypt.compare(password, DUMMY_HASH);
            return res.status(401).json({
                error: "Invalid credentials",
            })
        }
        const passwordCorrect = await bcrypt.compare(password, user.passwordHash);
        if (!passwordCorrect) {
            await recordSecurityEvent({
                userId: user._id,
                type: "LOGIN_FAILED",
                req,
            });
            return res.status(401).json({
                error: "Invalid credentials",
            })
        }
        if (!user.emailVerifiedAt) {
            return res.status(403).json({
                error:
                    "Please verify your email before logging in",
            });
        }

        const familyId = crypto.randomUUID();

        const session = await Session.create({
            userId: user._id,
            refreshTokenHash: "pending",
            familyId,
            expiresAt: new Date(Date.now() + refreshTokenMaxAge),
        })

        // handing out of tokens by server
        const accessToken = jwt.sign(
            {
                sub: user.id,
                role: user.role,
            },
            process.env.ACCESS_TOKEN_SECRET,
            {
                expiresIn: "15m",
                algorithm: "HS256",
            }
        )
        const refreshToken = jwt.sign(
            {
                sub: user.id,
                sid: session.id,
                fid: familyId,
            },
            process.env.REFRESH_TOKEN_SECRET,
            {
                expiresIn: "7d",
                algorithm: "HS256",
            }
        )

        session.refreshTokenHash = hashToken(refreshToken);

        session.lastUsedAt = new Date();

        await session.save();
        res.cookie(
            "refresh",
            refreshToken,
            refreshCookieOptions);
        
        await recordSecurityEvent({
            userId: user._id,
            type: "LOGIN_SUCCESS",
            req,
            metadata: {
                sessionId:
                    session.id,
            },
        });

        return res.json({
            accessToken,
        })

    } catch (error) {
        next(error);
    }
}

export const getMe = async (req, res, next) => {
    try {
        const user = await User.findById(req.user.sub).select("-passwordHash");
        if (!user) {
            return res.status(404).json({
                error: "User not found",
            })
        }
        return res.json(
            {
                user,
            }
        )
    } catch (error) {
        next(error);
    }
}

export const refresh = async (req, res) => {
    try {
        const token = req.cookies.refresh;
        if (!token) {
            return res.status(401).json({
                error: "Missing refresh token",
            })
        }
        const payload = jwt.verify(
            token,
            process.env.REFRESH_TOKEN_SECRET,
            {
                algorithms: ["HS256"],
            }
        );

        const session = await Session.findById(payload.sid);
        if (!session) {
            return res.status(401).json({
                error: "Invalid refresh token",
            });
        }
        if (session.revokedAt) {
            return res.status(401).json({
                error: "Invalid refresh token",
            });
        }
        if (session.expiresAt <= new Date()) {
            return res.status(401).json({
                error: "Invalid refresh token",
            });
        }

        const user = await User.findById(session.userId);
        if (!user) {
            return res.status(401).json({
                error: "Invalid refresh token",
            });
        }
        const incoming = hashToken(token);
        const valid =
            incoming.length === session.refreshTokenHash.length &&
            crypto.timingSafeEqual(
                Buffer.from(incoming),
                Buffer.from(session.refreshTokenHash)
            );
        // const valid = await bcrypt.compare(
        //     token,
        //     session.refreshTokenHash
        // );
        // token use detected
        if (!valid) {
            await Session.updateMany(
                {
                    familyId:
                        session.familyId,

                    revokedAt: null,
                },
                {
                    $set: {
                        revokedAt:
                            new Date(),
                    },
                }
            );
            await recordSecurityEvent({
                userId: user._id,
                type: "REFRESH_REUSE_DETECTED",
                req,
                metadata: { sessionId: session.id },
            });
            return res.status(401).json({
                error: "Refresh token reuse detected"
            })
        }
        // Generate new tokens
        const newAccessToken = jwt.sign(
            {
                sub: user.id,
                role: user.role,
            },
            process.env.ACCESS_TOKEN_SECRET,
            {
                expiresIn: "15m",
                algorithm: "HS256",
            }
        );

        const newRefreshToken = jwt.sign(
            {
                sub: user.id,
                sid: session.id,
                fid: session.familyId,
            },
            process.env.REFRESH_TOKEN_SECRET,
            {
                expiresIn: "7d",
                algorithm: "HS256",
            }
        );
        // roteate refresh token
        session.refreshTokenHash = hashToken(newRefreshToken);
        session.lastUsedAt = new Date();
        await session.save();

        res.cookie(
            "refresh",
            newRefreshToken,
            refreshCookieOptions
        );

        return res.json({
            accessToken: newAccessToken,
        });
    } catch (error) {
        return res.status(401).json({
            error: "Invalid or expired refresh token",
        });
    }
}

export const logout = async (req, res) => {
    const token = req.cookies.refresh;
    if (token) {
        try {
            const payload = jwt.verify(
                token,
                process.env.REFRESH_TOKEN_SECRET,
                {
                    algorithms: ["HS256"],
                }
            );
            
            const session = await Session.findByIdAndUpdate(payload.sid, {
                revokedAt: new Date(),
            });

            if (session) {
                await recordSecurityEvent({
                    userId: session.userId,
                    type: "LOGOUT",
                    req,
                });
            }
        } catch {
            // Token is already invalid or expired.
        }
    }

    res.clearCookie(
        "refresh",
        {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "strict",
            path: "/api/auth",
        }
    );

    return res.json({
        message: "Logged out",
    });
};

export const getSessions = async (
    req,
    res,
    next
) => {
    try {
        const sessions =
            await Session.find({
                userId:
                    req.user.sub,

                revokedAt: null,
            })
                .select(
                    "_id createdAt lastUsedAt expiresAt"
                )
                .sort({
                    createdAt: -1,
                });

        return res.json({
            sessions,
        });

    } catch (error) {
        next(error);
    }
};

export const revokeSession = async (
    req,
    res,
    next
) => {
    try {
        const session =
            await Session.findOne({
                _id:
                    req.params.sessionId,

                userId:
                    req.user.sub,

                revokedAt: null,
            });

        if (!session) {
            return res.status(404).json({
                error:
                    "Session not found",
            });
        }

        session.revokedAt =
            new Date();

        await session.save();

        await recordSecurityEvent({
            userId:
                req.user.sub,

            type:
                "SESSION_REVOKED",

            req,

            metadata: {
                sessionId:
                    session.id,
            },
        });

        return res.json({
            message:
                "Session revoked",
        });

    } catch (error) {
        next(error);
    }
};