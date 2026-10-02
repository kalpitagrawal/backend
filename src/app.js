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
app.use(express.json());
app.use(cookieParser());

app.get("/health", (req, res) => {
    res.json({
        message: "api is working",
    });
});

app.use("/api/auth", authRoutes);

export default app;