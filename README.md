# UploadGuard x402 — File Upload, S3/R2 Presigned URL, SVG XSS & Zip-Slip Firewall

Deterministic sub-5ms firewall catching Zip-Slip archive path traversal (`../../`), stored `<svg>` XSS (`<script>`/`onload`/`foreignObject`), magic-byte MIME spoofing & polyglots (`GIF89a<html>`), unbounded S3/R2 presigned PUT URLs, unsanitized `originalname` writes, decompression bombs, and missing `multer`/`FastAPI` size limits via Base USDC x402 (`$0.002`), Streamable HTTP MCP, and zero-network CLI.

## Endpoints

- **Live Web:** [https://uploadguard.psyverse.fun](https://uploadguard.psyverse.fun)
- **Remote MCP:** `https://uploadguard.psyverse.fun/mcp`
- **x402 Discovery:** `https://uploadguard.psyverse.fun/.well-known/x402.json`
- **OpenAPI 3.1:** `https://uploadguard.psyverse.fun/openapi.json`
- **All-98-Kit Bundle ($59):** [https://sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)

## Zero-Network CLI & Local MCP

```bash
npx -y github:gewenbo01-debug/uploadguard-x402 --audit-handler --sample
npx -y github:gewenbo01-debug/uploadguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/uploadguard-x402 --stdio
```

[![UploadGuard x402 MCP Connector](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/uploadguard-x402/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/uploadguard-x402)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-uploadguard-x402-4678299d/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-uploadguard-x402-4678299d)

