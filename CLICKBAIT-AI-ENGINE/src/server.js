import app from "./app.js";

const PORT = process.env.PORT || 3002;

const server = app.listen(PORT, () => {
  console.log(`[CLICKBAIT AI Engine] Server listening on http://localhost:${PORT}`);
  console.log(`  - Health Check: GET http://localhost:${PORT}/health`);
  console.log(`  - Threat Analysis: POST http://localhost:${PORT}/analyze`);
});

export default server;
