import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import app from "../src/app.js";

test("API Endpoint Verification: GET /health and POST /analyze", async (t) => {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  const baseUrl = `http://localhost:${port}`;

  await t.test("GET /health returns 200 and healthy status", async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.status, "healthy");
    assert.equal(data.service, "clickbait-ai-engine");
  });

  await t.test("POST /analyze processes email payload", async () => {
    const payload = {
      source: "email",
      sender: "placement@kiit.ac.in",
      subject: "Placement Circular",
      body: "Registration is open on the official portal.",
      urls: ["https://kiit.ac.in/placements"],
      domains: ["kiit.ac.in"],
    };

    const res = await fetch(`${baseUrl}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.status, "success");
    assert.equal(data.risk_assessment.risk_level, "LOW");
    assert.ok(Array.isArray(data.evidence_indicators));
  });

  await t.test("POST /analyze handles invalid payload cleanly", async () => {
    const res = await fetch(`${baseUrl}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify("invalid-string"),
    });

    assert.equal(res.status, 400);
    const data = await res.json();
    assert.equal(data.status, "error");
  });

  server.close();
});
