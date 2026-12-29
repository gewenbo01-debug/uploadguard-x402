import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditLiveUploadUrl,
  auditUploadHandler,
  auditUploadPayload,
  getSampleHardenPlan,
  getSampleUploadAudit,
  hardenUploadArtifact,
  validateUploadInput,
} from "./uploadEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_upload_handler",
    description:
      "Deterministic upload & S3/R2 presigned URL firewall: flags Zip-Slip extraction, originalname path traversal, missing multer fileSize caps, unbounded presigned PUTs & unsafe sharp/media calls.",
    annotations: {
      title: "Upload & Presign Handler Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Upload route or S3 presign source code" },
        url: { type: "string", format: "uri", description: "Optional public https:// source URL to fetch safely and audit" },
        filename: { type: "string", description: "Filename (e.g. upload-handler.js, s3-presign.js)" },
        sample: { type: "boolean", description: "Return calibrated unsafe Multer Zip-Slip audit sample" },
      },
    },
  },
  {
    name: "audit_upload_payload",
    description:
      "Inspect uploaded SVG/HTML content, leading magic bytes, claimed extension & archive entry paths for stored XSS, GIF89a polyglot spoofing & Zip-Slip traversal.",
    annotations: {
      title: "Upload Payload & Magic-Byte Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw SVG/markup or file header bytes" },
        filename: { type: "string", description: "Claimed uploaded filename (e.g. avatar.png, icon.svg)" },
        claimedMime: { type: "string", description: "Claimed Content-Type header" },
        archiveEntries: { type: "array", items: { type: "string" }, description: "Archive entry paths to check for Zip-Slip" },
        sample: { type: "boolean", description: "Return calibrated SVG XSS & polyglot payload audit sample" },
      },
    },
  },
  {
    name: "harden_upload_artifact",
    description:
      "Emit hardened Multer/S3 presigned POST handler with UUID keys, magic-byte validation & limits, or strip script/onload/foreignObject tags from SVG uploads.",
    annotations: {
      title: "Deterministic Upload Hardener",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Upload handler code or SVG payload to harden" },
        filename: { type: "string", description: "Filename (default upload-handler.js)" },
        sample: { type: "boolean", description: "Return calibrated upload hardening diff sample" },
      },
    },
  },
  {
    name: "get_uploadguard_health",
    description: "Check UploadGuard x402 service health, Base USDC treasury address, and deterministic upload rule engine status.",
    annotations: {
      title: "UploadGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_uploadguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
                rules: 10,
                pricingUsd: { auditHandler: 0.002, auditPayload: 0.002, harden: 0.003, fixtures: 0.002 },
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_upload_handler") {
      if (!args.sample && !args.content && !args.url) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide content, url, or set sample=true." }],
        });
      }
      const validationErr = validateUploadInput({
        ...(args.content !== undefined ? { content: args.content } : {}),
        ...(args.url !== undefined ? { url: args.url } : {}),
        ...(args.sample ? { sample: true } : {}),
      });
      if (validationErr) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: validationErr }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/upload/audit-handler",
        amountAtomic: PRICING.auditHandlerAtomic,
        description: "File Upload Handler & S3/R2 Presign Security Audit",
        runner: async () => {
          if (args.url) return auditLiveUploadUrl(args.url);
          if (args.sample) return getSampleUploadAudit("unsafe_multer_zipslip");
          return auditUploadHandler({ content: args.content, filename: args.filename || "upload-handler.js" });
        },
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_upload_payload") {
      if (!args.sample && !args.content && !args.archiveEntries) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide content, archiveEntries, or set sample=true." }],
        });
      }
      const validationErr = validateUploadInput({
        ...(args.content !== undefined ? { content: args.content } : {}),
        ...(args.archiveEntries !== undefined ? { archiveEntries: args.archiveEntries } : {}),
        ...(args.sample ? { sample: true } : {}),
      });
      if (validationErr) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: validationErr }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/upload/audit-payload",
        amountAtomic: PRICING.auditPayloadAtomic,
        description: "Upload Payload Magic-Byte, SVG XSS & Zip-Slip Audit",
        runner: async () =>
          args.sample
            ? getSampleUploadAudit("svg_xss_polyglot")
            : auditUploadPayload({
                content: args.content || "",
                filename: args.filename || "upload.svg",
                claimedMime: args.claimedMime || "",
                archiveEntries: args.archiveEntries || [],
              }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "harden_upload_artifact") {
      if (!args.sample && !args.content) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide content or set sample=true." }],
        });
      }
      const validationErr = args.content ? validateUploadInput({ content: args.content }) : null;
      if (validationErr) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: validationErr }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/upload/harden",
        amountAtomic: PRICING.hardenAtomic,
        description: "Deterministic Upload Handler & SVG Sanitization",
        runner: async () =>
          args.sample
            ? getSampleHardenPlan("unsafe_multer_zipslip")
            : hardenUploadArtifact({ content: args.content, filename: args.filename || "upload-handler.js" }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
