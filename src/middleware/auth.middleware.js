import jwt from "jsonwebtoken";

export const requireAuth = (req, res, next) => {
    const header = req.headers.authorization;

    if (!header?.startsWith("Bearer ")) {
        return res.status(401).json({
            error: "Missing token",
        })
    }

    const token = header.slice(7);

    try {
        const payload = jwt.verify(
            token,
            process.env.ACCESS_TOKEN_SECRET,
            {
                algorithms: ["HS256"],
            }
        )

        req.user = payload;
        next();
    } catch (error) {
        return res.status(401).json({
            error: "Invalid or expired token",
        });
    }
}