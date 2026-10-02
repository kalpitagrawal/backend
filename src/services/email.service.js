import { email } from "zod";
import transporter from "../config/mailer";

export const sendVerificationEmail = async (email, token) => {
    const verificationUrl = 
        `${process.env.FRONTEND_URL}` +
        `/verify-email?token=${token}`;
    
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