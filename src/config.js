export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/uploadguard-x402";
export const SERVICE_NAME = "UploadGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://uploadguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/uploadguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/uploadguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/uploadguard-x402/badges/score.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "uploadguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditHandlerUsd: 0.002,
  auditHandlerAtomic: "2000",
  auditPayloadUsd: 0.002,
  auditPayloadAtomic: "2000",
  hardenUsd: 0.003,
  hardenAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "handler", scenario: "unsafe_multer_zipslip", label: "Multer Missing Limits + originalname Traversal + Zip-Slip (BLOCK)" },
  { mode: "handler", scenario: "unsafe_s3_presign", label: "Unbounded S3/R2 Presigned PUT + Same-Origin Inline SVG (BLOCK)" },
  { mode: "payload", scenario: "svg_xss_polyglot", label: "Stored SVG <script>/onload XSS + GIF89a Polyglot Spoof (BLOCK)" },
  { mode: "handler", scenario: "hardened_upload_baseline", label: "Magic-Byte + UUID Key + Sandboxed CDN Upload Baseline (ALLOW)" },
  { mode: "harden", scenario: "unsafe_multer_zipslip", label: "Auto-Harden Vulnerable Upload Handler & Sanitize SVG" },
  { mode: "fixtures", scenario: "all", label: "Generate All 4 File Upload & S3 Security Chaos Fixtures" },
];

export const UPLOADGUARD_GUIDES = [
  {
    slug: "stop-zip-slip-and-originalname-path-traversal",
    title: "Stop Zip-Slip Archive Extraction & originalname Path Traversal in Node/Python",
    description:
      "Deterministic upload security firewall catching ../../etc/passwd archive entries, unsanitized req.file.originalname joins, and missing path.resolve containment.",
    summary:
      "Joining req.file.originalname directly into fs.writeFile or extracting ZIP/TAR entries without verifying path.resolve prefix lets attackers overwrite server routes and .env files.",
    competitor: "Naive filename.replace('../', '')",
    competitorRule:
      "Single-pass string replacements fail against ....// nested bypasses, backslashes, URL-encoded %2e%2e%2f, and symlink archive entries.",
    pitfalls: [
      "Passing req.file.originalname or UploadFile.filename directly into path.join(uploadDir, name).",
      "Extracting ZIP or TAR archives via adm-zip/unzipper/tarfile without checking resolved target starts with destination + path.sep.",
      "Allowing symlink entries inside uploaded ZIP/TAR packages to point outside the extraction directory.",
    ],
    rows: [
      ["Audit Latency", "< 5ms deterministic code & archive-manifest scan", "Manual code review hours"],
      ["Traversal Defense", "UG-01 & UG-05 enforce UUID keys + canonical prefix containment", "Bypassable string replace"],
      ["Pricing", "$0.002 Base USDC per call or $19 MIT kit", "$300+/mo enterprise SAST"],
    ],
    faqs: [
      {
        q: "Why is string replacing '../' insufficient against Zip-Slip and path traversal?",
        a: "Single-pass replacements collapse ....// back into ../ or miss Windows backslash separators and symlinks. Always generate a fresh UUID storage key and verify path.resolve(base, entry).startsWith(path.resolve(base) + path.sep).",
      },
      {
        q: "Can I run UploadGuard offline before merging backend upload PRs?",
        a: "Yes. Run npx -y github:gewenbo01-debug/uploadguard-x402 --scan-dir . locally with zero external network calls.",
      },
    ],
  },
  {
    slug: "block-stored-svg-xss-and-magic-byte-polyglots",
    title: "Block Stored SVG XSS, MIME Spoofing & GIF89a Polyglot Uploads",
    description:
      "Catch <script>, onload=, foreignObject, and javascript: links in SVG uploads plus magic-byte mismatches where .png hides HTML/JS payloads.",
    summary:
      "Accepting image/* uploads based on req.file.mimetype lets users upload malicious SVG files that run JavaScript in your main app origin and steal session tokens.",
    competitor: "Client Content-Type & extension checks",
    competitorRule:
      "HTTP Content-Type headers and file extensions are trivially forged by attackers; browsers sniff HTML/SVG bytes when X-Content-Type-Options: nosniff is missing.",
    pitfalls: [
      "Trusting file.mimetype === 'image/png' or filename.endsWith('.png') without checking magic bytes.",
      "Serving user-uploaded image/svg+xml inline on the same origin as authentication cookies.",
      "Allowing GIF89a<html> polyglots or unstripped EXIF payloads through avatar endpoints.",
    ],
    rows: [
      ["Payload Inspection", "UG-02 & UG-03 validate magic bytes, SVG DOM & polyglot markers", "Header trust only"],
      ["Auto-Hardening", "POST /api/upload/harden strips SVG scripts & enforces nosniff", "Manual regex patches"],
      ["Integration", "Streamable HTTP /mcp, x402 REST & offline CLI", "Heavy SaaS AV gateway"],
    ],
    faqs: [
      {
        q: "How does UploadGuard detect MIME-spoofed uploads?",
        a: "POST /api/upload/audit-payload inspects leading magic bytes (%PDF-, PNG, JPEG, GIF, ZIP) against the claimed extension/Content-Type and scans for embedded <script> or HTML tags.",
      },
      {
        q: "Does POST /api/upload/harden sanitize SVG files cleanly?",
        a: "Yes. It strips <script>, <foreignObject>, on* event handlers, and javascript: URIs so sanitized SVGs pass re-audit.",
      },
    ],
  },
  {
    slug: "harden-s3-and-r2-presigned-upload-urls",
    title: "Harden AWS S3 & Cloudflare R2 Presigned PUT/POST Upload Policies",
    description:
      "Audit getSignedUrl / createPresignedPost configs for missing ContentLengthRange caps, missing ContentType locks, and excessive ExpiresIn windows.",
    summary:
      "Issuing a PutObjectCommand presigned URL without ContentLength, ContentType, and short ExpiresIn lets any user upload a 50GB binary or malicious HTML file to your bucket.",
    competitor: "Default PutObjectCommand presign snippets",
    competitorRule:
      "Copy-pasted SDK examples omit size bounds, allow arbitrary keys, and set 1-hour+ expiration windows that stay valid even after a user session ends.",
    pitfalls: [
      "Calling getSignedUrl(s3, new PutObjectCommand(...), { expiresIn: 3600 }) without ContentType or ContentLength.",
      "Using user-supplied filenames directly as S3 Object Keys instead of tenant-scoped UUID prefixes.",
      "Serving S3/R2 buckets from the main app domain without Content-Disposition: attachment.",
    ],
    rows: [
      ["S3/R2 Policy Audit", "UG-04 flags missing length caps, long TTLs & user-controlled keys", "Not checked by AWS SDK"],
      ["Sandboxed Serving", "UG-08 enforces nosniff + sandboxed usercontent CDN origin", "Default inline HTML risk"],
      ["Self-Host Option", "6-file MIT kit ($19) or All-98-Kit Bundle ($59)", "Enterprise cloud DLP"],
    ],
    faqs: [
      {
        q: "Why should presigned upload URLs use createPresignedPost or strict ContentLength?",
        a: "PUT presigned URLs without signed ContentLength or POST policy content-length-range allow attackers to exhaust S3/R2 storage and egress quotas with multi-gigabyte objects.",
      },
      {
        q: "What ExpiresIn TTL does UploadGuard recommend for presigned uploads?",
        a: "Keep presigned upload TTLs at 300 seconds (5 minutes) or less, scoped to a server-generated tenant/UUID object key.",
      },
    ],
  },
  {
    slug: "prevent-decompression-bombs-and-multer-dos",
    title: "Prevent ZIP Bombs, Image Pixel-Flood OOMs & Unbounded Multer Uploads",
    description:
      "Detect missing multer/busboy fileSize limits, unguarded sharp/Pillow pixel dimensions, and XML Billion Laughs entity expansion before server OOMs.",
    summary:
      "A 42KB compressed PNG or 100KB ZIP bomb expands into gigabytes of RAM inside sharp, Pillow, or unzipper unless explicit fileSize and limitInputPixels guards are set.",
    competitor: "Default express/multer memoryStorage()",
    competitorRule:
      "Default multer({ storage: memoryStorage() }) without limits: { fileSize, files } buffers multi-hundred-MB payloads into Node heap until the worker crashes.",
    pitfalls: [
      "Initializing multer() or busboy() without explicit limits.fileSize and limits.files.",
      "Resizing user images in sharp() or Pillow without limitInputPixels or MAX_IMAGE_PIXELS.",
      "Parsing uploaded SVG/XML or DOCX files with entity expansion enabled.",
    ],
    rows: [
      ["DoS & OOM Rules", "UG-06 & UG-07 catch missing fileSize, pixel bounds & XML entities", "Discovered after OOM crash"],
      ["EXIF Privacy", "UG-10 checks GPS/EXIF metadata stripping before public CDN", "Silent user location leaks"],
      ["Pricing", "$0.002-$0.003 Base USDC or $19 MIT kit", "$200+/mo WAF add-ons"],
    ],
    faqs: [
      {
        q: "Why does UploadGuard flag multer memoryStorage without limits?",
        a: "Unbounded memoryStorage buffers entire multipart streams in RAM, letting a handful of concurrent uploads trigger Node out-of-memory restarts.",
      },
      {
        q: "Does UploadGuard store my uploaded samples or code?",
        a: "No. Every audit and hardening run is stateless in memory in under 5ms with zero payload retention.",
      },
    ],
  },
  {
    slug: "eliminate-imagemagick-exiftool-command-injection",
    title: "Eliminate ImageMagick, ffmpeg & ExifTool Shell Command Injection",
    description:
      "Block child_process.exec / os.system shell-outs on uploaded filenames and unsafe delegate processing on user-supplied PDFs and SVGs.",
    summary:
      "Passing a user filename or unvalidated PDF/SVG into child_process.exec('convert ' + name) lets an attacker inject shell commands or trigger ImageMagick/Ghostscript SSRF.",
    competitor: "Shell-out exec wrappers",
    competitorRule:
      "Concatenating filenames into bash strings or spawning ImageMagick with default policy.xml turns image thumbnailers into remote code execution vectors.",
    pitfalls: [
      "Using child_process.exec or Python subprocess(shell=True) with uploaded filenames.",
      "Running ImageMagick convert/identify on untrusted SVG/MVG/PDF delegates without strict policy.xml.",
      "Trusting uploaded photo metadata without stripping EXIF GPS coordinates.",
    ],
    rows: [
      ["RCE Detection", "UG-09 blocks exec/shell=True media CLI calls & unsafe delegates", "Silent shell injection"],
      ["Auto-Hardener", "Flags unsafe exec calls and enforces safe spawn array arguments", "Manual security patch"],
      ["MCP Support", "Streamable HTTP /mcp & offline --stdio mode", "No agent integration"],
    ],
    faqs: [
      {
        q: "Why should media processors avoid child_process.exec with filenames?",
        a: "Even sanitized filenames can contain shell metacharacters or argument flags (--). Use execFile/spawn with shell:false and server-generated UUID paths.",
      },
      {
        q: "How do Claude Code, Cursor, or OpenClaw connect to UploadGuard?",
        a: "Point remote MCP clients to https://uploadguard.psyverse.fun/mcp or run npx -y github:gewenbo01-debug/uploadguard-x402 --stdio locally.",
      },
    ],
  },
];
