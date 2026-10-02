import SecurityEvent
    from "../models/SecurityEvent.js";

export async function recordSecurityEvent({
    userId,
    type,
    req,
    metadata = {},
}) {
    await SecurityEvent.create({
        userId,

        type,

        ipAddress:
            req.ip,

        userAgent:
            req.get("user-agent"),

        metadata,
    });
}