import mongoose from "mongoose";

const sessionSchema = mongoose.Schema({
    userId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: "User",
        required: true,
        index: true,
    },
    refreshTokenHash: {
        type: String,
        required: true,
    },
    familyId: {
        type: String,
        required: true,
        index: true,
    },
    revokedAt: {
        type: Date,
        default: null,
    },
    expiresAt: {
        type: Date,
        required: true,
    },
    lastUsedAt: {
        type: Date,
        default: null,
    },
}, {
    timestamps: true,
})

const Session = mongoose.model("Session", sessionSchema);
export default Session;