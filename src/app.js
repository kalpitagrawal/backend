import express from "express";

const app = express();

app.use(express.json());

app.get("/health", (req, res) => {
    res.json({
        message: "api is working",
    });
});

export default app;