import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
  UPLOADGUARD_GUIDES,
} from "./config.js";
import { generateUploadFixtures, getSampleHardenPlan, getSampleUploadAudit } from "./uploadEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/upload/audit-handler`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic file upload & S3/R2 presigned URL firewall catching Zip-Slip, originalname traversal, missing fileSize limits & shell-out media injection ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditHandlerAtomic,
        "File Upload Handler & S3/R2 Presign Security Audit ($0.002 Base USDC)",
        `${baseUrl}/api/upload/audit-handler`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/upload/audit-payload`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Inspect uploaded SVG/markup payloads, magic bytes & ZIP archive entry paths for stored XSS, polyglot GIF89a spoofing & Zip-Slip traversal ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditPayloadAtomic,
        "Upload Payload Magic-Byte, SVG XSS & Zip-Slip Audit ($0.002 Base USDC)",
        `${baseUrl}/api/upload/audit-payload`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/upload/harden`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Auto-harden upload handlers with UUID keys, magic-byte checks & bounded S3 presigned POST policies, or strip SVG XSS scripts in <5ms ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenAtomic,
        "Deterministic Upload Handler & SVG Sanitization ($0.003 Base USDC)",
        `${baseUrl}/api/upload/harden`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/upload/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 4 calibrated Zip-Slip, S3 presign, SVG XSS polyglot & hardened upload chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated File Upload & S3 Security Chaos Fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/upload/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic File Upload, S3/R2 Presigned URL, SVG XSS & Zip-Slip Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/handler`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "File upload, S3/R2 presigned URL, SVG XSS, Zip-Slip & magic-byte security firewall catching MIME spoofing, path traversal & missing fileSize caps via x402 ($0.002), Streamable HTTP MCP & CLI.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/upload/audit-handler", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditHandlerAtomic },
        { path: "/api/upload/audit-payload", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditPayloadAtomic },
        { path: "/api/upload/harden", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.hardenAtomic },
        { path: "/api/upload/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleHandler = getSampleUploadAudit("unsafe_multer_zipslip");
  const samplePayload = getSampleUploadAudit("svg_xss_polyglot");
  const sampleHarden = getSampleHardenPlan("unsafe_multer_zipslip");
  const sampleFixtures = generateUploadFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic File Upload, S3/R2 Presigned URL, SVG XSS, Zip-Slip & Polyglot Magic-Byte Firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/handler, /api/sample/payload, /api/sample/harden, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 UploadGuard Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/handler": {
        get: {
          operationId: "getSampleHandlerAudit",
          summary: "Free calibrated Multer Zip-Slip & originalname traversal audit sample",
          security: [],
          responses: { "200": { description: "Deterministic upload handler audit JSON" } },
        },
      },
      "/api/sample/payload": {
        get: {
          operationId: "getSamplePayloadAudit",
          summary: "Free calibrated SVG XSS, GIF89a polyglot & archive Zip-Slip audit sample",
          security: [],
          responses: { "200": { description: "Deterministic upload payload audit JSON" } },
        },
      },
      "/api/sample/harden": {
        get: {
          operationId: "getSampleUploadHarden",
          summary: "Free calibrated upload handler & SVG hardening diff preview",
          security: [],
          responses: { "200": { description: "Hardened upload code JSON" } },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleUploadFixtures",
          summary: "Free calibrated file upload & S3 chaos fixtures",
          security: [],
          responses: { "200": { description: "Chaos fixtures JSON" } },
        },
      },
      "/api/upload/audit-handler": {
        post: {
          operationId: "auditUploadHandler",
          summary: "Audit upload handler or S3/R2 presigned URL code for Zip-Slip, traversal & missing limits ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.002",
            currency: "USDC",
            network: "eip155:8453",
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                    repo: { type: "string" },
                  },
                },
                example: {
                  content: "const target = path.join('/var/uploads', req.file.originalname);",
                  filename: "upload-handler.js",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic upload handler audit JSON",
              content: { "application/json": { example: sampleHandler } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
      "/api/upload/audit-payload": {
        post: {
          operationId: "auditUploadPayload",
          summary: "Inspect uploaded SVG/markup payload, magic bytes & archive entry paths ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.002",
            currency: "USDC",
            network: "eip155:8453",
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                    claimedMime: { type: "string" },
                    archiveEntries: { type: "array", items: { type: "string" } },
                  },
                },
                example: {
                  content: "<svg onload='alert(1)'><script>fetch('/x')</script></svg>",
                  filename: "avatar.png",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic payload audit JSON",
              content: { "application/json": { example: samplePayload } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
      "/api/upload/harden": {
        post: {
          operationId: "hardenUpload",
          summary: "Emit hardened upload handler/S3 presign code or strip SVG XSS payloads ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.003",
            currency: "USDC",
            network: "eip155:8453",
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                  },
                },
                example: {
                  content: "<svg onload='alert(1)'><script>x</script><circle cx='10' cy='10' r='5'/></svg>",
                  filename: "icon.svg",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Hardened upload output JSON",
              content: { "application/json": { example: sampleHarden } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
      "/api/upload/fixtures": {
        get: {
          operationId: "getUploadFixtures",
          summary: "Generate calibrated file upload & S3 chaos fixtures ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: ["x402"],
            pricingMode: "fixed",
            price: "0.002",
            currency: "USDC",
            network: "eip155:8453",
          },
          responses: {
            "200": {
              description: "File upload chaos fixtures JSON",
              content: { "application/json": { example: sampleFixtures } },
            },
            "402": { description: "Payment Required (x402 EIP-3009 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Deterministic sub-5ms File Upload, S3/R2 Presigned URL, SVG XSS, Zip-Slip & Polyglot Magic-Byte Firewall (Base USDC x402 + Streamable HTTP MCP + Zero-Network CLI).

- Live Web: ${baseUrl}/
- Remote MCP: ${baseUrl}/mcp
- x402 Discovery: ${baseUrl}/.well-known/x402.json
- OpenAPI 3.1: ${baseUrl}/openapi.json
- GitHub: ${GITHUB_REPO_URL}
- CLI: npx -y github:gewenbo01-debug/uploadguard-x402 --audit-handler --sample

## Free Endpoints
- GET ${baseUrl}/api/health
- GET ${baseUrl}/api/sample/handler
- GET ${baseUrl}/api/sample/payload
- GET ${baseUrl}/api/sample/harden
- GET ${baseUrl}/api/sample/fixtures
- GET ${baseUrl}/api/sample-kit

## Paid x402 Endpoints (Base USDC eip155:8453 -> ${PAY_TO_ADDRESS})
- POST ${baseUrl}/api/upload/audit-handler ($0.002)
- POST ${baseUrl}/api/upload/audit-payload ($0.002)
- POST ${baseUrl}/api/upload/harden ($0.003)
- GET ${baseUrl}/api/upload/fixtures ($0.002)

## Guides
${UPLOADGUARD_GUIDES.map((g) => `- ${baseUrl}/guides/${g.slug}: ${g.title}`).join("\n")}
`;
}
