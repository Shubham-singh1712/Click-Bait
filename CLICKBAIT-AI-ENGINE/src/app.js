import express from "express";
import cors from "cors";
import { RiskEngine } from "./analyzers/riskEngine.js";

const app = express();

// Middleware
app.use(cors());
app.use(express.json({ limit: "10mb" }));

// GET /health
app.get("/health", (req, res) => {
  res.json({
    status: "healthy",
    service: "clickbait-ai-engine",
    version: "1.0.0",
    description: "AI Security Intelligence Engine for CLICKBAIT",
    timestamp_utc: new Date().toISOString(),
  });
});

// POST /analyze
app.post("/analyze", (req, res) => {
  try {
    const payload = req.body;

    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return res.status(400).json({
        status: "error",
        error: "Invalid request payload. Expected a JSON object with communication fields.",
      });
    }

    // Run AI Risk Evaluation
    const assessment = RiskEngine.evaluate(payload);

    return res.json(assessment);
  } catch (err) {
    console.error("AI Engine analysis error:", err);
    return res.status(500).json({
      status: "error",
      error: "Internal error occurred during AI threat evaluation.",
      message: err.message,
    });
  }
});

// 404 Handler
app.use((req, res) => {
  res.status(404).json({
    status: "error",
    error: `Endpoint '${req.method} ${req.originalUrl}' not found. Available endpoints: GET /health, POST /analyze`,
  });
});

// Global Error Handler (Handles JSON parse errors & unexpected exceptions)
app.use((err, req, res, next) => {
  if (err instanceof SyntaxError || err.type === "entity.parse.failed" || err.status === 400) {
    return res.status(400).json({
      status: "error",
      error: "Malformed JSON payload provided in request body.",
    });
  }

  console.error("Unhandled server error:", err);
  return res.status(500).json({
    status: "error",
    error: "Internal server error",
  });
});

export default app;
