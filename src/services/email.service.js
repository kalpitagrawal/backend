import transporter from "../config/mailer.js";

const isDev = process.env.NODE_ENV !== "production";

export const sendVerificationEmail = async (email, token) => {
    const verificationUrl = 
        `${process.env.FRONTEND_URL}` +
        `/verify-email?token=${token}`;
    
    if (isDev) console.log("VERIFY LINK:", verificationUrl);
    
    await transporter.sendMail({
        from:
            process.env.SMTP_FROM_EMAIL,

        to: email,

        subject:
            "Verify your email",

        text:
            `Verify your email: ${verificationUrl}`,
    });
}

export const sendPasswordResetEmail = async (
    email,
    token
) => {
    const resetUrl =
        `${process.env.FRONTEND_URL}` +
        `/reset-password?token=${token}`;
    
    if (isDev) console.log("RESET LINK:", resetUrl);

    await transporter.sendMail({
        from:
            process.env.SMTP_FROM_EMAIL,

        to: email,

        subject:
            "Reset your password",

        text:
            `Reset your password: ${resetUrl}`,
    });
}