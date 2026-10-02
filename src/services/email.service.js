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