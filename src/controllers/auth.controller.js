import bcrypt from 'bcryptjs';
import User from '../models/User.js';
import { z } from 'zod';
import jwt from "jsonwebtoken";
import crypto from "crypto";
import Session from '../models/Session.js';
import { generateAccountToken } from '../utils/account-token.js';
import AccountToken from '../models/AccountToken.js';
import { sendVerificationEmail } from '../services/email.service.js';

const registerSchema = z.object({
    email: z.string().email(),
    password: z.string().min(8).max(72),
});

const loginSchema = z.object({
    email: z.string().email(),
    password: z.string().min(1),
});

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

    path: "/api/auth/refresh",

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
                    1000 * 60 * 5 // 5 min
                ),
        });

        await sendVerificationEmail(
            user.email,
            rawToken
        );

        return res.status(201).json({
            id: user.id,
            email: user.email,
        })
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

        return res.json({
            message:
                "Email verified successfully",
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
            return res.status(401).json({
                error: "Invalid credentials",
            })
        }
        const passwordCorrect = await bcrypt.compare(password, user.passwordHash);
        if (!passwordCorrect) {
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

        const familyId = crypto.randomUUID();

        const session = await Session.create({
            userId: user._id,
            refreshTokenHash: "pending",
            familyId,
            expiresAt: new Date(Date.now() + refreshTokenMaxAge),
        })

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

        session.refreshTokenHash = await bcrypt.hash(refreshToken, 12);
        await session.save();

        res.cookie(
            "refresh",
            refreshToken,
            refreshCookieOptions);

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
        const valid = await bcrypt.compare(
            token,
            session.refreshTokenHash
        );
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
        session.refreshTokenHash = await bcrypt.hash(
            newRefreshToken,
            12
        );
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

            await Session.findByIdAndUpdate(payload.sid, {
                revokedAt: new Date(),
            });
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
            path: "/api/auth/refresh",
        }
    );

    return res.json({
        message: "Logged out",
    });
};