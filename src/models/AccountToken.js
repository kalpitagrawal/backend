import mongoose from "mongoose";

const accountTokenSchema = mongoose.Schema({
    userId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: "User",
        required: true,
        index: true,
    },
    tokenHash: {
        type: String,
        required: true,
    },
    type: {
        type: String,
        enum: [
            "email_verification",
            "password_reset",
        ],
        required: true,
        index: true,
    },
    expiresAt: {
        type: Date,
        required: true,
        index: true,
    },
    usedAt: {
        type: Date,
        default: null,
    },
}, {
    timestamps: true,
})

const AccountToken = mongoose.model("AccountToken", accountTokenSchema);
export default AccountToken;