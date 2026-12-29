#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  auditUploadHandler,
  auditUploadPayload,
  generateUploadFixtures,
  getSampleHardenPlan,
  getSampleUploadAudit,
  hardenUploadArtifact,
} from "../src/uploadEngine.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit-handler")) {
  const target = getArg("--audit-handler");
  const scenario = getArg("--scenario", "unsafe_multer_zipslip");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleUploadAudit(scenario), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditUploadHandler({ content: text, filename: path.basename(target) });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--audit-payload")) {
  const target = getArg("--audit-payload");
  const scenario = getArg("--scenario", "svg_xss_polyglot");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleUploadAudit(scenario), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditUploadPayload({ content: text, filename: path.basename(target) });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  if (!fs.existsSync(dir)) {
    console.error(JSON.stringify({ ok: false, error: `Directory not found: ${dir}` }));
    process.exit(1);
  }
  const results = [];
  for (const name of fs.readdirSync(dir)) {
    const low = name.toLowerCase();
    if (!/\.(js|mjs|ts|tsx|py|svg)$/i.test(low)) continue;
    const full = path.join(dir, name);
    if (!fs.statSync(full).isFile()) continue;
    if (!/(upload|presign|s3|multer|storage|avatar|media|svg|zip)/i.test(low)) continue;
    const txt = fs.readFileSync(full, "utf8");
    results.push(auditUploadHandler({ content: txt, filename: name }));
  }
  console.log(JSON.stringify({ ok: true, dir, scanned: results.length, results }, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 1;
} else if (args.includes("--harden")) {
  const target = getArg("--harden");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleHardenPlan("unsafe_multer_zipslip"), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(hardenUploadArtifact({ content: text, filename: path.basename(target) }), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateUploadFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`UploadGuard x402 CLI (https://uploadguard.psyverse.fun)
Usage:
  uploadguard-x402 --stdio
  uploadguard-x402 --audit-handler <upload-handler.js>
  uploadguard-x402 --audit-handler --sample [--scenario unsafe_multer_zipslip|unsafe_s3_presign]
  uploadguard-x402 --audit-payload <avatar.svg>
  uploadguard-x402 --scan-dir .
  uploadguard-x402 --harden <upload-handler.js|icon.svg>
  uploadguard-x402 --fixtures [all|unsafe_multer_zipslip|unsafe_s3_presign|svg_xss_polyglot]`);
}
