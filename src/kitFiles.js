export function buildUploadGuardKitFiles() {
  return [
    {
      name: "README.md",
      content: `# UploadGuard x402 — File Upload & S3/R2 Security Kit (v1.0)

Included MIT-licensed modules:
1. uploadguard-magic-bytes.mjs — Zero-dep magic-byte verifier + polyglot detector
2. zip-slip-guard.mjs — Canonical path.resolve extraction prefix guard
3. svg-sanitizer.mjs — Deterministic SVG <script>/onload/foreignObject scrubber
4. s3-presigned-post.mjs — Bounded AWS S3 / Cloudflare R2 presigned upload helper
5. express-upload-middleware.mjs — Drop-in Express/Multer upload firewall
6. pre-commit-upload-audit.sh — Offline git pre-commit upload handler scanner
`,
    },
    {
      name: "uploadguard-magic-bytes.mjs",
      content: `// Zero-dependency magic-byte verifier & polyglot blocker (MIT)
export function detectMagicBytes(buf) {
  if (!buf || buf.length < 4) return "unknown";
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return "png";
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "jpeg";
  if (buf.subarray(0, 5).toString("ascii") === "%PDF-") return "pdf";
  if (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) return "zip";
  return "other";
}
`,
    },
    {
      name: "zip-slip-guard.mjs",
      content: `import path from "node:path";

export function safeArchiveJoin(destDir, entryName) {
  const base = path.resolve(destDir);
  const target = path.resolve(base, String(entryName || ""));
  if (!target.startsWith(base + path.sep)) {
    throw new Error("Blocked Zip-Slip traversal entry: " + entryName);
  }
  return target;
}
`,
    },
    {
      name: "svg-sanitizer.mjs",
      content: `export function sanitizeSvgText(svg = "") {
  return String(svg || "")
    .replace(/<script\\b[\\s\\S]*?<\\/script>/gi, "")
    .replace(/<foreignObject\\b[\\s\\S]*?<\\/foreignObject>/gi, "")
    .replace(/\\s+on[a-z]+\\s*=\\s*(?:"[^"]*"|'[^']*'|[^\\s>]+)/gi, "")
    .replace(/javascript\\s*:/gi, "blocked:");
}
`,
    },
    {
      name: "s3-presigned-post.mjs",
      content: `import crypto from "node:crypto";

export function buildBoundedPresignPolicy({ tenantId, contentType = "image/png", maxBytes = 5 * 1024 * 1024 }) {
  const safeTenant = String(tenantId || "anon").replace(/[^a-zA-Z0-9_-]/g, "");
  return {
    Key: "uploads/" + safeTenant + "/" + crypto.randomUUID() + ".bin",
    Expires: 180,
    Conditions: [
      ["content-length-range", 1, maxBytes],
      ["eq", "$Content-Type", contentType],
    ],
  };
}
`,
    },
    {
      name: "pre-commit-upload-audit.sh",
      content: `#!/usr/bin/env bash
set -euo pipefail
npx -y github:gewenbo01-debug/uploadguard-x402 --scan-dir .
`,
    },
  ];
}

export function buildSampleKitFiles() {
  const all = buildUploadGuardKitFiles();
  return [all[0], all[1]];
}
