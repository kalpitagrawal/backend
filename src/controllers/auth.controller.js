import bcrypt from 'bcryptjs';
import User from '../models/User.js';
import { z } from 'zod';
import jwt from "jsonwebtoken";

const registerSchema = z.object({
    email: z.string().email(),
    password: z.string().min(8).max(72),
});

export const register = async (req, res, next) => {
    try {
        const { email, password } = registerSchema.parse(req.body);

        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(409).json({
                error: "Email already in use",
            })
        }

        const passwordHash = await bcrypt.hash(password, 12);

        const user = await User.create({
            email,
            passwordHash,
        })

        return res.status(201).json({
            id: user.id,
            email: user.email,
        })
    } catch (error) {
        next(error);
    }
};

const loginSchema = z.object({
    email: z.string().email(),
    password: z.string().min(1),
});

export const login = async (req, res, next) => {
    try {
        const { email, password } = loginSchema.parse(req.body);
        const user = await User.findOne({ email });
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

        // handing out of tokens by server
        const accessToken = jwt.sign(
            {
                sub: user.id,
                role: user.role,
            },
            process.env.ACCESS_TOKEN_SECRET,
            {
                expiresIn: "15m",
            }
        )

        const refreshToken = jwt.sign(
            {
                sub: user.id,
            },
            process.env.REFRESH_TOKEN_SECRET,
            {
                expiresIn: "7d",
            }
        )

        user.refreshTokenHash = await bcrypt.hash(refreshToken, 10);
        await user.save();

        res.cookie("refresh", refreshToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "strict",
            path: "/api/auth/refresh",
            maxAge: 7 * 24 * 60 * 60 * 1000,
        })

        return res.json({
            accessToken,
        })

    } catch (error) {
        next(error);
    }
}

export const getMe = async (req, res) => {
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

export const refresh = async (req, res, next) => {
    try {
        const token = req.cookies.refresh;
        if (!token) {
            return res.status(401).json({
                error: "Missing refresh token",
            })
        }
        const payload = jwt.verify(
            token,
            process.env.REFRESH_TOKEN_SECRET
        )
        const user = await User.findById(payload.sub);
        if (!user || !user.refreshTokenHash) {
            return res.status(401).json({
                error: "Invalid refresh token",
            });
        }
        const valid = await bcrypt.compare(
            token,
            user.refreshTokenHash
        );
        if (!valid) {
            return res.status(401).json({
                error:"Invalid refresh token"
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
            }
        );

        const newRefreshToken = jwt.sign(
            {
                sub: user.id,
            },
            process.env.REFRESH_TOKEN_SECRET,
            {
                expiresIn: "7d",
            }
        );
        // ROTATE refresh token
        user.refreshTokenHash = await bcrypt.hash(
            newRefreshToken,
            10
        );
        await user.save();

        res.cookie("refresh", newRefreshToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "strict",
            path: "/api/auth/refresh",
            maxAge: 7 * 24 * 60 * 60 * 1000,
        });

        return res.json({
            accessToken: newAccessToken,
        });
    } catch {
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
                process.env.REFRESH_TOKEN_SECRET
            );

            await User.findByIdAndUpdate(payload.sub, {
                refreshTokenHash: null,
            });
        } catch {
            // Token is already invalid/expired.
        }
        res.clearCookie("refresh", {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "strict",
            path: "/api/auth/refresh",
        });

        return res.json({
            message: "Logged out",
        });
    };
}