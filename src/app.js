import express from "express";
import authRoutes from "./routes/auth.routes.js";
import cookieParser from "cookie-parser";
import cors from "cors";
import helmet from "helmet";

const app = express();

app.use(helmet());
app.use(cors({
    origin:
        process.env.FRONTEND_URL ||
        "http://localhost:5173",
    
    credentials: true,
}))
app.use(express.json({
    limit: "10kb"
}));
app.use(cookieParser());

app.get("/health", (req, res) => {
    res.json({
        message: "api is working",
    });
});

app.use("/api/auth", authRoutes);

app.use(
    (error, req, res, next) => {

        console.error(error);

        if (
            error.name ===
            "ZodError"
        ) {
            return res.status(400).json({
                error:
                    "Invalid request data",
            });
        }

        return res.status(500).json({
            error:
                "Internal server error",
        });
    }
);


export default app;