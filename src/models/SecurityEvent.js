import mongoose from "mongoose";

const securityEventSchema =
    new mongoose.Schema(
        {
            userId: {
                type:
                    mongoose.Schema.Types.ObjectId,

                ref: "User",

                required: true,

                index: true,
            },

            type: {
                type: String,

                enum: [
                    "LOGIN_SUCCESS",
                    "LOGIN_FAILED",
                    "LOGOUT",
                    "REFRESH_REUSE_DETECTED",
                    "PASSWORD_CHANGED",
                    "PASSWORD_RESET",
                    "EMAIL_VERIFIED",
                    "SESSION_REVOKED",
                ],

                required: true,

                index: true,
            },

            ipAddress: {
                type: String,
                default: null,
            },

            userAgent: {
                type: String,
                default: null,
            },

            metadata: {
                type:
                    mongoose.Schema.Types.Mixed,

                default: {},
            },
        },
        {
            timestamps: true,
        }
    );

const SecurityEvent =
    mongoose.model(
        "SecurityEvent",
        securityEventSchema
    );

export default SecurityEvent;