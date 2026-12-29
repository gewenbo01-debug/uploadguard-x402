import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { routeRequest } from "../src/router.js";
import {
  auditUploadHandler,
  auditUploadPayload,
  generateUploadFixtures,
  getSampleUploadAudit,
  hardenUploadArtifact,
  parseGithubRepoRef,
  validateUploadInput,
} from "../src/uploadEngine.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Deterministic engine checks
const multerAudit = getSampleUploadAudit("unsafe_multer_zipslip");
assert.equal(multerAudit.verdict, "BLOCK");
assert.ok(multerAudit.findings.some((f) => f.ruleId === "UG-01"));
assert.ok(multerAudit.findings.some((f) => f.ruleId === "UG-03"));
assert.ok(multerAudit.findings.some((f) => f.ruleId === "UG-05"));
assert.ok(multerAudit.findings.some((f) => f.ruleId === "UG-07"));
assert.ok(multerAudit.findings.some((f) => f.ruleId === "UG-09"));

const s3Audit = getSampleUploadAudit("unsafe_s3_presign");
assert.equal(s3Audit.verdict, "BLOCK");
assert.ok(s3Audit.findings.some((f) => f.ruleId === "UG-04"));
assert.ok(s3Audit.findings.some((f) => f.ruleId === "UG-08"));

const polyAudit = getSampleUploadAudit("svg_xss_polyglot");
assert.equal(polyAudit.verdict, "BLOCK");
assert.ok(polyAudit.findings.some((f) => f.ruleId === "UG-01"));
assert.ok(polyAudit.findings.some((f) => f.ruleId === "UG-02"));
assert.ok(polyAudit.findings.some((f) => f.ruleId === "UG-03"));

const cleanAudit = getSampleUploadAudit("hardened_upload_baseline");
assert.equal(cleanAudit.verdict, "ALLOW");
assert.equal(cleanAudit.riskScore, 0);
assert.equal(cleanAudit.readinessScore, 100);

const hHandler = hardenUploadArtifact({
  content: `const target = path.join('/var/uploads', req.file.originalname); multer({ storage: multer.memoryStorage() });`,
  filename: "upload.js",
});
assert.equal(hHandler.postAudit.verdict, "ALLOW");
assert.equal(hHandler.postAudit.riskScore, 0);

const hSvg = hardenUploadArtifact({
  content: `<svg onload="alert(1)"><script>fetch('/x')</script><circle cx="10" cy="10" r="5"/></svg>`,
  filename: "icon.svg",
});
assert.ok(!hSvg.hardenedContent.includes("<script"));
assert.ok(!hSvg.hardenedContent.includes("onload="));
assert.equal(hSvg.postAudit.verdict, "ALLOW");

const fixtures = generateUploadFixtures({ scenario: "all" });
assert.equal(fixtures.fixturesCount, 4);

assert.ok(validateUploadInput({ url: "http://169.254.169.254/latest/meta-data" }));
assert.ok(validateUploadInput({ repo: "http://127.0.0.1/a/b" }));
assert.equal(parseGithubRepoRef("https://github.com/gewenbo01-debug/uploadguard-x402"), "gewenbo01-debug/uploadguard-x402");
assert.equal(validateUploadInput({ repo: "gewenbo01-debug/uploadguard-x402" }), null);

// 2. ZIP & HMAC & Multi-Chain ERC20 receipt verification
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
const tok = signKitToken({ txHash: "0x" + "a".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);
assert.equal(verifyKitToken(tok + "x").valid, false);

const polyReceipt = {
  status: "0x1",
  logs: [
    {
      address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x" + "0".repeat(64),
        "0x000000000000000000000000240c74a953fc04fe8cd713c68b53e94d9b449f8c",
      ],
      data: "0x" + (19000000).toString(16).padStart(64, "0"),
    },
  ],
};
assert.equal(evaluateTransferReceipt({ receipt: polyReceipt, chainKey: "polygon" }).ok, true);

// 3. HTTP server & x402 / MCP integration checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

try {
  const getPaths = [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/handler",
    "/api/sample/payload",
    "/api/sample/harden",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/badge.svg?scenario=unsafe_multer_zipslip",
    "/report?scenario=unsafe_multer_zipslip",
    "/guides/stop-zip-slip-and-originalname-path-traversal",
  ];
  for (const p of getPaths) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `GET ${p} failed`);
    const h = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(h.status, 200, `HEAD ${p} failed`);
  }

  for (const paid of ["/api/upload/audit-handler", "/api/upload/audit-payload", "/api/upload/harden"]) {
    const r = await fetch(`${base}${paid}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: "<svg onload='alert(1)'></svg>" }),
    });
    assert.equal(r.status, 402, `POST ${paid} should return 402`);
    assert.ok(r.headers.get("payment-required"), `POST ${paid} missing PAYMENT-REQUIRED`);
  }

  const fRes = await fetch(`${base}/api/upload/fixtures`);
  assert.equal(fRes.status, 402);
  assert.ok(fRes.headers.get("payment-required"));

  const mcpInit = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
  });
  assert.equal(mcpInit.status, 200);
  const initJson = await mcpInit.json();
  assert.equal(initJson.result.serverInfo.name, "io.github.gewenbo01-debug/uploadguard-x402");

  const mcpTools = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
  });
  const toolsJson = await mcpTools.json();
  assert.equal(toolsJson.result.tools.length, 4);
  assert.ok(toolsJson.result.tools.every((t) => t.annotations?.readOnlyHint === true));
} finally {
  server.close();
}

// 4. CLI stdio & sample smoke
const cliSample = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--audit-handler", "--sample"], { encoding: "utf8" });
assert.equal(cliSample.status, 0);
assert.equal(JSON.parse(cliSample.stdout).verdict, "BLOCK");

const stdioRun = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--stdio"], {
  input: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) + "\n",
  encoding: "utf8",
});
assert.equal(stdioRun.status, 0);
assert.equal(JSON.parse(stdioRun.stdout.trim()).result.tools.length, 4);

console.log("UploadGuard x402 verification passed (all suites green).");
