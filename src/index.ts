/**
 * @85mm/firestore-studio
 *
 * Enterprise Cloud Functions v2 + Cloud Firestore trigger kit for 85mm.ai.
 * Requires an Enterprise (`$1,499+/mo`) Company Partner API key (`85mm_...`,
 * min length 20) with `images:generate` and `images:list` scopes.
 *
 * Hardening guarantees verified against 85mm production contracts:
 * - RFC 4122 UUID v5 deterministic `Idempotency-Key` hashed over full `docRef.path`
 *   (passes `idempotency.ts` `UUID_RE` and prevents cross-tenant subcollection collisions).
 * - Fail-closed SSRF defense: requires `allowedSourceHosts` by default, resolves DNS
 *   A/AAAA records, unwraps IPv6-mapped IPv4, and rejects all private/loopback/metadata/CGNAT ranges.
 * - Streaming 20 MB hard cap (matching `PRODUCT_IMAGE_MAX_SIZE_MB = 20`) + magic-byte sniffing.
 * - Atomic `claimQueuedDocument` CAS support (prevents concurrent at-least-once trigger races).
 * - Polls `/api/v1/images/:id/status`, tolerates transient `429`/`5xx`, handles all 4 terminal
 *   states (`COMPLETED | NEEDS_REVIEW | FAILED | CANCELLED`), and fetches real delivery URLs
 *   (`{ originalUrl, generatedUrl, thumbnailUrl, urlExpiresAt }`, 60-min V4 signed URLs)
 *   with an optional `persistOutput` hook to archive permanently into customer Cloud Storage.
 */

import { createHash } from 'node:crypto';
import { lookup as nodeDnsLookup } from 'node:dns/promises';
import https from 'node:https';
import net from 'node:net';

export type AcceptedImageMime =
  | 'image/jpeg'
  | 'image/png'
  | 'image/webp'
  | 'image/heic'
  | 'image/heif';

export interface PartnerImageDeliveryUrls {
  originalUrl: string | null;
  generatedUrl: string | null;
  thumbnailUrl: string | null;
  urlExpiresAt?: string | null;
}

export interface FirestoreProductPhotoDoc {
  photoStatus?: 'queued' | 'processing' | 'completed' | 'needs_review' | 'failed' | 'cancelled';
  /** Raw base64 or data URL source image (<= 20 MB decoded). */
  sourceImageBase64?: string;
  /** HTTPS URL on an allowlisted origin (`allowedSourceHosts`). */
  sourceImageUrl?: string;
  sourceImageMimeType?: string;
  /** Optional Enterprise Saved Product Capsule ID (`brandId`). */
  brandId?: string;
  /** Scene prompt (10..2000 characters). */
  prompt?: string;
  aspectRatio?: string;
  imageQuality?: 'web' | 'social' | 'print';
  /** Ignored unless `config.trustDocumentRouting === true`. */
  workspaceId?: string;
  projectId?: string;
  /** Monotonic positive integer used to derive deterministic RFC 4122 UUID v5 idempotency key. */
  generationRev?: number;
  studioImageId?: string;
  studioDelivery?: PartnerImageDeliveryUrls;
  studioArchivedOutput?: Record<string, unknown>;
  studioError?: string | null;
}

export interface FirestoreDocRefLike {
  id: string;
  /** Full Firestore document path (e.g. `tenants/acme/products/sku-1`). Required to prevent cross-tenant key collision. */
  path: string;
  update(fields: Record<string, unknown>): Promise<unknown>;
}

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string; family: number }>>;

export interface FirestoreStudioTriggerConfig {
  /** Enterprise Company Partner API key (`85mm_...`, >= 20 chars) from Firebase Secret Manager. */
  apiKey: string;
  /** Must use HTTPS. Defaults to `https://85mm.ai`. */
  apiBaseUrl?: string;
  /** Default scene prompt (10..2000 chars) when document omits `prompt`. */
  defaultPrompt?: string;
  /** Defaults to `4:5`. */
  defaultAspectRatio?: string;
  /** Defaults to `print` (300 DPI). */
  defaultQuality?: 'web' | 'social' | 'print';
  /** Recommended: server-pinned Enterprise workspaceId & projectId. */
  workspaceId?: string;
  projectId?: string;
  /** Security guardrail: false by default so untrusted doc writes cannot route into another workspace. */
  trustDocumentRouting?: boolean;
  /**
   * Required by default when using `sourceImageUrl` (fail-closed SSRF protection).
   * Example: `['storage.googleapis.com', 'cdn.mybrand.com']`.
   */
  allowedSourceHosts?: readonly string[];
  /** Explicit opt-in to permit arbitrary globally-routable public HTTPS hosts when `allowedSourceHosts` is omitted. */
  allowUnrestrictedPublicHosts?: boolean;
  /** Poll interval in milliseconds. Defaults to 3000ms. */
  pollIntervalMs?: number;
  /** Max poll attempts before exiting cleanly in `processing` with `studioImageId`. Defaults to 40. */
  maxPollAttempts?: number;
  /** Per-request HTTP timeout in milliseconds. Defaults to 15000ms. */
  requestTimeoutMs?: number;
  /**
   * Atomic Firestore transaction CAS callback: transition `photoStatus` from `'queued'` -> `'processing'`
   * inside `runTransaction` and return `true` iff this invocation won the claim.
   */
  claimQueuedDocument?: (docRef: FirestoreDocRefLike) => Promise<boolean>;
  /**
   * Recommended: copy the 60-minute signed `delivery.generatedUrl` into your own permanent
   * Firebase Storage / GCS bucket and return permanent metadata stored under `studioArchivedOutput`.
   */
  persistOutput?: (args: {
    imageId: string;
    status: 'COMPLETED' | 'NEEDS_REVIEW';
    delivery: PartnerImageDeliveryUrls;
    docRef: FirestoreDocRefLike;
  }) => Promise<Record<string, unknown> | undefined>;
  /** Injectable fetch & DNS lookup for zero-network unit tests. */
  fetchImpl?: typeof fetch;
  dnsLookupImpl?: DnsLookupFn;
}

const UUID_V5_NAMESPACE_BYTES = Buffer.from('6ba7b8109dad11d180b400c04fd430c8', 'hex');
const ENTERPRISE_API_KEY_RE = /^85mm_[A-Za-z0-9_-]{15,200}$/;
const SAFE_DOC_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const MIN_PROMPT_LENGTH = 10;
const MAX_PROMPT_LENGTH = 2000;
/** Matches `PRODUCT_IMAGE_MAX_SIZE_MB = 20` in `85mm/shared/src/image-generation-constants.ts`. */
export const MAX_SOURCE_IMAGE_BYTES = 20 * 1024 * 1024;

const CANONICAL_MIME_MAP: Readonly<Record<string, AcceptedImageMime>> = {
  'image/jpeg': 'image/jpeg',
  'image/jpg': 'image/jpeg',
  'image/pjpeg': 'image/jpeg',
  'image/png': 'image/png',
  'image/x-png': 'image/png',
  'image/webp': 'image/webp',
  'image/heic': 'image/heic',
  'image/heif': 'image/heif',
};

const DEFAULT_STUDIO_PROMPT =
  'Editorial luxury commercial studio photograph on warm limestone with soft directional daylight and crisp natural shadow';

export function validateEnterpriseApiKey(rawKey: string | undefined | null): string {
  const key = (rawKey ?? '').trim();
  if (!ENTERPRISE_API_KEY_RE.test(key)) {
    throw new Error(
      'Invalid 85mm Enterprise Partner API key (must match /^85mm_[A-Za-z0-9_-]{15,200}$/, min length 20).',
    );
  }
  return key;
}

export function validateApiBaseUrl(rawUrl: string | undefined): string {
  const value = (rawUrl ?? 'https://85mm.ai').trim();
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error('Invalid apiBaseUrl');
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    throw new Error('apiBaseUrl must be a clean HTTPS origin without credentials');
  }
  return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
}

export function normalizeSourceMimeType(raw?: string | null): AcceptedImageMime {
  if (!raw) return 'image/jpeg';
  const cleaned = raw.trim().toLowerCase().split(';')[0]?.trim() ?? '';
  const mapped = CANONICAL_MIME_MAP[cleaned];
  if (!mapped) {
    throw new Error(`Unsupported source image MIME type "${cleaned}". Expected JPG, PNG, WEBP, HEIC, or HEIF.`);
  }
  return mapped;
}

export function sniffImageMimeFromMagicBytes(buf: Uint8Array): AcceptedImageMime | null {
  if (buf.byteLength < 12) return null;
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return 'image/png';
  }
  // WEBP: RIFF....WEBP
  if (
    buf[0] === 0x52 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x46 &&
    buf[8] === 0x57 &&
    buf[9] === 0x45 &&
    buf[10] === 0x42 &&
    buf[11] === 0x50
  ) {
    return 'image/webp';
  }
  // HEIC / HEIF ISO BMFF ftyp box at offset 4..8
  if (buf[4] === 0x66 && buf[5] === 0x74 && buf[6] === 0x79 && buf[7] === 0x70) {
    const brand = Buffer.from(buf.subarray(8, 12)).toString('ascii').toLowerCase();
    if (brand === 'heic' || brand === 'heix' || brand === 'hevc' || brand === 'hevx') return 'image/heic';
    if (brand === 'mif1' || brand === 'msf1' || brand === 'heif') return 'image/heif';
  }
  return null;
}

/**
 * Derive a deterministic RFC 4122 UUID v5 string (passes `85mm` `idempotency.ts` `UUID_RE`)
 * from the full Firestore document path (`docRef.path`) + Firebase project ID + revision.
 */
export function buildDeterministicUuidV5IdempotencyKey(
  firebaseProjectId: string,
  docPath: string,
  generationRev = 1,
): string {
  const proj = firebaseProjectId.trim();
  const path = docPath.trim();
  if (!proj || !path) {
    throw new Error('firebaseProjectId and full docRef.path are required for idempotency key derivation');
  }
  const rev = Number.isSafeInteger(generationRev) && generationRev >= 1 ? generationRev : 1;
  const payload = JSON.stringify([proj, path, rev]);
  const hash = createHash('sha1').update(UUID_V5_NAMESPACE_BYTES).update(payload, 'utf8').digest();
  const bytes = Uint8Array.from(hash.subarray(0, 16));
  bytes[6] = (bytes[6]! & 0x0f) | 0x50; // Version 5
  bytes[8] = (bytes[8]! & 0x3f) | 0x80; // RFC 4122 variant
  const hex = Buffer.from(bytes).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local + GCP metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24 & TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 6to4 relay
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast & reserved 224.0.0.0/4 + 240.0.0.0/4
  return false;
}

function expandIpv6ToWords(rawIp: string): number[] | null {
  const clean = rawIp.toLowerCase().split('%')[0] ?? '';
  // Convert embedded dotted-quad IPv4 suffix (e.g. ::ffff:169.254.169.254) into two 16-bit hex words
  let normalized = clean;
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1 && clean.slice(lastColon + 1).includes('.')) {
    const v4 = clean.slice(lastColon + 1);
    const octets = v4.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return null;
    }
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    normalized = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = normalized.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 0) return null;
  const full = [...left, ...Array<string>(Math.max(0, missing)).fill('0'), ...right];
  if (full.length !== 8) return null;
  const words = full.map((h) => (/^[0-9a-f]{1,4}$/.test(h) ? parseInt(h, 16) : NaN));
  return words.some(Number.isNaN) ? null : words;
}

export function isPrivateOrReservedIp(rawAddress: string): boolean {
  const stripped = rawAddress.trim().replace(/^\[|\]$/g, '');
  const version = net.isIP(stripped);
  if (version === 4) return isPrivateOrReservedIpv4(stripped);
  if (version === 6) {
    const w = expandIpv6ToWords(stripped);
    if (!w) return true;
    const isZeroPrefix4 = w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0;
    const isZeroPrefix5 = isZeroPrefix4 && w[4] === 0;
    // :: (unspecified), ::1 (loopback), and deprecated IPv4-compatible ::/96 (RFC 4291)
    if (isZeroPrefix5 && w[5] === 0) return true;
    // IPv4-mapped ::ffff:0:0/96
    if (isZeroPrefix5 && w[5] === 0xffff) {
      const v4 = `${(w[6]! >> 8) & 0xff}.${w[6]! & 0xff}.${(w[7]! >> 8) & 0xff}.${w[7]! & 0xff}`;
      return isPrivateOrReservedIpv4(v4);
    }
    // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
    if (isZeroPrefix4 && w[4] === 0xffff && w[5] === 0) return true;
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (w[0] === 0x0064 && w[1] === 0xff9b && ((w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) || w[2] === 0x0001)) {
      return true;
    }
    // Discard-only 100::/64
    if (w[0] === 0x0100 && w[1] === 0 && w[2] === 0 && w[3] === 0) return true;
    // Teredo 2001::/32 and documentation 2001:db8::/32
    if (w[0] === 0x2001 && (w[1] === 0x0000 || w[1] === 0x0db8)) return true;
    // 6to4 2002::/16 (can embed private IPv4 inside bits 16..47)
    if (w[0] === 0x2002) return true;
    // Unique local fc00::/7 (includes GCP IPv6 metadata fd20:ce::254)
    if ((w[0]! & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10
    if ((w[0]! & 0xffc0) === 0xfe80) return true;
    // Deprecated site-local fec0::/10
    if ((w[0]! & 0xffc0) === 0xfec0) return true;
    // Multicast ff00::/8
    if ((w[0]! & 0xff00) === 0xff00) return true;
    return false;
  }
  return true; // Fail closed on unparseable address
}

export interface SafeResolvedSourceUrl {
  url: URL;
  hostname: string;
  pinnedIp: string;
  family: 4 | 6;
}

export async function assertSafeHttpsSourceUrl(args: {
  rawUrl: string;
  allowedSourceHosts?: readonly string[];
  allowUnrestrictedPublicHosts?: boolean;
  dnsLookupImpl?: DnsLookupFn;
}): Promise<SafeResolvedSourceUrl> {
  let parsed: URL;
  try {
    parsed = new URL(args.rawUrl);
  } catch {
    throw new Error('Invalid sourceImageUrl');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('sourceImageUrl must use HTTPS');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credentialed sourceImageUrl is forbidden');
  }
  if (parsed.port !== '' && parsed.port !== '443') {
    throw new Error('Non-443 ports on sourceImageUrl are forbidden');
  }

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const unbracketed = host.replace(/^\[|\]$/g, '');
  if (
    !unbracketed ||
    unbracketed === 'localhost' ||
    unbracketed.endsWith('.local') ||
    unbracketed.endsWith('.internal') ||
    unbracketed.endsWith('.localhost')
  ) {
    throw new Error('Private or loopback sourceImageUrl hosts are forbidden');
  }

  const hasAllowlist = Array.isArray(args.allowedSourceHosts) && args.allowedSourceHosts.length > 0;
  if (!hasAllowlist && !args.allowUnrestrictedPublicHosts) {
    throw new Error(
      'allowedSourceHosts must be configured for sourceImageUrl (or opt in via allowUnrestrictedPublicHosts: true)',
    );
  }
  if (hasAllowlist) {
    const allowSet = new Set(
      args.allowedSourceHosts!.map((h) => h.trim().toLowerCase().replace(/\.+$/, '')),
    );
    if (!allowSet.has(unbracketed)) {
      throw new Error(`Host "${unbracketed}" is not in allowedSourceHosts`);
    }
  }

  // Literal IP check (covers IPv4 and IPv6 literals including [::ffff:a9fe:a9fe])
  const literalVersion = net.isIP(unbracketed);
  if (literalVersion === 4 || literalVersion === 6) {
    if (isPrivateOrReservedIp(unbracketed)) {
      throw new Error('Private or reserved IP literal is forbidden');
    }
    return {
      url: parsed,
      hostname: unbracketed,
      pinnedIp: unbracketed,
      family: literalVersion,
    };
  }

  // DNS resolution check across ALL A and AAAA records (returns pinned IP to eliminate DNS rebinding TOCTOU)
  const lookupFn: DnsLookupFn =
    args.dnsLookupImpl ?? ((h) => nodeDnsLookup(h, { all: true, verbatim: true }));
  const records = await lookupFn(unbracketed);
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error('DNS resolution returned no records for sourceImageUrl host');
  }
  let pinned: { address: string; family: 4 | 6 } | undefined;
  for (const record of records) {
    const ipVer = net.isIP(record.address);
    if ((ipVer !== 4 && ipVer !== 6) || isPrivateOrReservedIp(record.address)) {
      throw new Error('sourceImageUrl resolved to a private, loopback, or metadata IP address');
    }
    if (!pinned) {
      pinned = { address: record.address, family: ipVer };
    }
  }
  if (!pinned) {
    throw new Error('DNS resolution yielded no valid pinned IP');
  }

  return {
    url: parsed,
    hostname: unbracketed,
    pinnedIp: pinned.address,
    family: pinned.family,
  };
}

/**
 * Download an HTTPS source image while pinning the TCP socket strictly to the
 * pre-validated IP address returned by `assertSafeHttpsSourceUrl` (eliminates
 * DNS-rebinding TOCTOU between DNS check and socket connect), preserving TLS SNI,
 * forbidding redirects, and enforcing a hard streaming byte ceiling.
 */
export async function fetchPinnedHttpsSourceImage(args: {
  resolved: SafeResolvedSourceUrl;
  timeoutMs: number;
  maxBytes?: number;
  requestImpl?: typeof https.request;
}): Promise<Buffer> {
  const maxBytes = args.maxBytes ?? MAX_SOURCE_IMAGE_BYTES;
  const reqFn = args.requestImpl ?? https.request;
  const { url, hostname, pinnedIp, family } = args.resolved;

  return new Promise<Buffer>((resolve, reject) => {
    let settled = false;
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = reqFn(
      {
        protocol: 'https:',
        hostname,
        port: 443,
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        agent: false,
        signal: AbortSignal.timeout(args.timeoutMs),
        servername: net.isIP(hostname) ? undefined : hostname,
        headers: {
          Host: hostname,
          Accept: 'image/*',
        },
        lookup: ((_host: string, opts: unknown, cb: (...cbArgs: unknown[]) => void) => {
          const allRequested = Boolean(opts && typeof opts === 'object' && (opts as { all?: boolean }).all);
          if (allRequested) {
            cb(null, [{ address: pinnedIp, family }]);
          } else {
            cb(null, pinnedIp, family);
          }
        }) as unknown as typeof import('node:dns').lookup,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          res.destroy();
          fail(new Error('Redirects on sourceImageUrl are forbidden'));
          return;
        }
        if (status < 200 || status >= 300) {
          res.destroy();
          fail(new Error(`Source image fetch rejected with HTTP ${status}`));
          return;
        }
        const declared = Number(res.headers['content-length'] ?? '0');
        if (Number.isFinite(declared) && declared > maxBytes) {
          res.destroy();
          fail(new Error(`Source image exceeds ${maxBytes} byte limit`));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer | Uint8Array) => {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          total += buf.byteLength;
          if (total > maxBytes) {
            res.destroy();
            fail(new Error(`Source image stream exceeded ${maxBytes} byte limit`));
            return;
          }
          chunks.push(buf);
        });
        res.on('error', (err) => fail(err instanceof Error ? err : new Error(String(err))));
        res.on('end', () => {
          if (settled) return;
          if (total === 0) {
            fail(new Error('Source image body is empty'));
            return;
          }
          settled = true;
          resolve(Buffer.concat(chunks, total));
        });
      },
    );

    req.setTimeout(args.timeoutMs, () => {
      req.destroy(new Error(`Source image fetch timed out after ${args.timeoutMs}ms`));
    });
    req.on('error', (err) => fail(err instanceof Error ? err : new Error(String(err))));
    req.end();
  });
}

async function readResponseWithByteLimit(res: Response, maxBytes: number): Promise<Buffer> {
  const contentLengthHeader = res.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new Error(`Source image exceeds ${maxBytes} byte limit`);
    }
  }
  if (!res.body) {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.byteLength === 0 || buf.byteLength > maxBytes) {
      throw new Error(`Source image size is empty or exceeds ${maxBytes} byte limit`);
    }
    return buf;
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new Error(`Source image stream exceeded ${maxBytes} byte limit`);
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  if (total === 0) {
    throw new Error('Source image body is empty');
  }
  return Buffer.concat(chunks, total);
}

async function resolveInputImage(
  doc: FirestoreProductPhotoDoc,
  config: FirestoreStudioTriggerConfig,
  fetchFn: typeof fetch,
  timeoutMs: number,
): Promise<{ base64: string; mimeType: AcceptedImageMime } | undefined> {
  const cleanBrandId = typeof doc.brandId === 'string' ? doc.brandId.trim() : '';
  if (cleanBrandId) {
    if (!SAFE_DOC_ID_RE.test(cleanBrandId)) {
      throw new Error('Invalid brandId format');
    }
    return undefined;
  }

  if (typeof doc.sourceImageBase64 === 'string' && doc.sourceImageBase64.trim()) {
    let raw = doc.sourceImageBase64.trim();
    let embeddedMime: string | undefined;
    while (raw.startsWith('data:') && raw.includes(',')) {
      const header = raw.slice(5, raw.indexOf(','));
      const mimePart = header.split(';')[0]?.trim();
      if (mimePart) embeddedMime = mimePart;
      raw = raw.slice(raw.indexOf(',') + 1).trim();
    }
    if (!raw || raw.startsWith('data:')) {
      throw new Error('Invalid sourceImageBase64 payload');
    }
    const decoded = Buffer.from(raw, 'base64');
    if (decoded.byteLength === 0 || decoded.byteLength > MAX_SOURCE_IMAGE_BYTES) {
      throw new Error('sourceImageBase64 exceeds 20 MB binary limit or is empty');
    }
    const sniffed = sniffImageMimeFromMagicBytes(decoded);
    const mimeType =
      sniffed ?? normalizeSourceMimeType(doc.sourceImageMimeType ?? embeddedMime);
    return { base64: decoded.toString('base64'), mimeType };
  }

  if (typeof doc.sourceImageUrl === 'string' && doc.sourceImageUrl.trim()) {
    const resolved = await assertSafeHttpsSourceUrl({
      rawUrl: doc.sourceImageUrl.trim(),
      allowedSourceHosts: config.allowedSourceHosts,
      allowUnrestrictedPublicHosts: config.allowUnrestrictedPublicHosts,
      dnsLookupImpl: config.dnsLookupImpl,
    });
    let buf: Buffer;
    if (config.fetchImpl) {
      // Custom fetchImpl injected (unit tests)
      const res = await fetchFn(resolved.url.toString(), {
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) {
        throw new Error(`Source image fetch rejected with HTTP ${res.status}`);
      }
      buf = await readResponseWithByteLimit(res, MAX_SOURCE_IMAGE_BYTES);
    } else {
      // Production path: pin socket directly to validated IP to eliminate DNS rebinding TOCTOU
      buf = await fetchPinnedHttpsSourceImage({
        resolved,
        timeoutMs,
        maxBytes: MAX_SOURCE_IMAGE_BYTES,
      });
    }
    const sniffed = sniffImageMimeFromMagicBytes(buf);
    if (!sniffed) {
      throw new Error('Fetched sourceImageUrl bytes are not a valid JPG, PNG, WEBP, or HEIC image');
    }
    return { base64: buf.toString('base64'), mimeType: sniffed };
  }

  throw new Error('Document must provide sourceImageBase64, sourceImageUrl, or brandId');
}

async function safeReadJson(res: Response): Promise<Record<string, unknown>> {
  const text = await res.text();
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  } catch {
    return { rawText: text.slice(0, 200) };
  }
}

function sanitizeStudioError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  // Strip any query strings or bearer tokens before storing in client-readable Firestore doc
  return raw
    .replace(/https?:\/\/[^\s"'<>]+/gi, '[redacted-url]')
    .replace(/85mm_[A-Za-z0-9_-]+/g, '[redacted-key]')
    .slice(0, 300);
}

function extractImageIdFromGenerateResponse(payload: Record<string, unknown>): string {
  const data = (payload.data ?? payload) as Record<string, unknown>;
  if (typeof data.imageId === 'string' && data.imageId) return data.imageId;
  if (typeof data.id === 'string' && data.id) return data.id;
  if (Array.isArray(data.images) && data.images.length > 0) {
    const first = data.images[0] as Record<string, unknown>;
    if (typeof first?.id === 'string' && first.id) return first.id;
  }
  throw new Error('85mm Partner API response did not include an image id');
}

function normalizePrompt(docPrompt: string | undefined, defaultPrompt: string | undefined): string {
  const candidate = (docPrompt ?? defaultPrompt ?? DEFAULT_STUDIO_PROMPT).trim();
  if (candidate.length < MIN_PROMPT_LENGTH || candidate.length > MAX_PROMPT_LENGTH) {
    throw new Error(`Prompt must be between ${MIN_PROMPT_LENGTH} and ${MAX_PROMPT_LENGTH} characters`);
  }
  return candidate;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Core processor invoked from a customer's `onDocumentWritten` / `onDocumentCreated`
 * Cloud Functions v2 Firestore trigger.
 */
export async function processFirestoreProductShoot(args: {
  firebaseProjectId: string;
  docRef: FirestoreDocRefLike;
  data: FirestoreProductPhotoDoc | undefined;
  config: FirestoreStudioTriggerConfig;
}): Promise<{
  status: 'skipped' | 'completed' | 'needs_review' | 'processing' | 'failed' | 'cancelled';
  imageId?: string;
}> {
  const { firebaseProjectId, docRef, data, config } = args;
  if (!data || data.photoStatus !== 'queued') {
    return { status: 'skipped' };
  }

  const fetchFn = config.fetchImpl ?? globalThis.fetch;
  const timeoutMs = config.requestTimeoutMs ?? 15_000;

  // Validate server config up front so misconfiguration is surfaced cleanly
  const apiKey = validateEnterpriseApiKey(config.apiKey);
  const baseUrl = validateApiBaseUrl(config.apiBaseUrl);

  // Atomic CAS claim when provided (prevents concurrent at-least-once trigger race)
  if (config.claimQueuedDocument) {
    const wonClaim = await config.claimQueuedDocument(docRef);
    if (!wonClaim) {
      return { status: 'skipped' };
    }
  } else {
    await docRef.update({
      photoStatus: 'processing',
      studioError: null,
    });
  }

  try {
    const idempotencyKey = buildDeterministicUuidV5IdempotencyKey(
      firebaseProjectId,
      docRef.path,
      data.generationRev ?? 1,
    );

    const workspaceId = (
      config.trustDocumentRouting ? data.workspaceId ?? config.workspaceId : config.workspaceId
    )?.trim();
    const projectId = (
      config.trustDocumentRouting ? data.projectId ?? config.projectId : config.projectId
    )?.trim();
    if (workspaceId && !SAFE_DOC_ID_RE.test(workspaceId)) {
      throw new Error('Invalid workspaceId format');
    }
    if (projectId && !SAFE_DOC_ID_RE.test(projectId)) {
      throw new Error('Invalid projectId format');
    }

    const cleanBrandId = typeof data.brandId === 'string' ? data.brandId.trim() : '';
    const originalImage = await resolveInputImage(data, config, fetchFn, timeoutMs);
    const prompt = normalizePrompt(data.prompt, config.defaultPrompt);

    const requestBody: Record<string, unknown> = {
      ...(workspaceId ? { workspaceId } : {}),
      ...(projectId ? { projectId } : {}),
      ...(cleanBrandId ? { brandId: cleanBrandId } : {}),
      ...(originalImage ? { originalImage } : {}),
      controls: {
        prompt,
        aspectRatio: (data.aspectRatio ?? config.defaultAspectRatio ?? '4:5').trim(),
        imageQuality: data.imageQuality ?? config.defaultQuality ?? 'print',
        numberOfImages: 1,
        labelLock: true,
      },
    };

    const genRes = await fetchFn(`${baseUrl}/api/v1/images/generate`, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'X-Api-Key': apiKey,
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
        'Idempotency-Key': idempotencyKey,
      },
      body: JSON.stringify(requestBody),
      signal: AbortSignal.timeout(timeoutMs),
    });

    const genJson = await safeReadJson(genRes);
    if (genRes.status === 409) {
      // Another invocation already owns this exact UUID v5 idempotency key; never clobber to failed
      return { status: 'skipped' };
    }
    if (!genRes.ok) {
      const errMsg =
        ((genJson.error as Record<string, unknown> | undefined)?.message as string | undefined) ??
        (typeof genJson.message === 'string' && genJson.message.trim() ? genJson.message : undefined) ??
        `Partner API HTTP ${genRes.status}`;
      throw new Error(errMsg);
    }

    const imageId = extractImageIdFromGenerateResponse(genJson);
    const pollIntervalMs = config.pollIntervalMs ?? 3_000;
    const maxPollAttempts = config.maxPollAttempts ?? 40;

    for (let attempt = 0; attempt < maxPollAttempts; attempt += 1) {
      if (pollIntervalMs > 0) {
        await sleep(pollIntervalMs);
      }

      // Poll lightweight joined-job status endpoint (`partner-response.ts` canonical statusEndpoint)
      const statusRes = await fetchFn(
        `${baseUrl}/api/v1/images/${encodeURIComponent(imageId)}/status`,
        {
          method: 'GET',
          redirect: 'error',
          headers: { 'X-Api-Key': apiKey, Authorization: `Bearer ${apiKey}` },
          signal: AbortSignal.timeout(timeoutMs),
        },
      );

      // Tolerate transient rate-limit or gateway errors so an active paid render is never marked failed
      if (
        statusRes.status === 429 ||
        statusRes.status === 502 ||
        statusRes.status === 503 ||
        statusRes.status === 504
      ) {
        continue;
      }
      if (!statusRes.ok) {
        throw new Error(`Partner status check failed (HTTP ${statusRes.status})`);
      }

      const statusJson = await safeReadJson(statusRes);
      const statusData = (statusJson.data ?? statusJson) as Record<string, unknown>;
      const remoteStatus = String(statusData.status ?? '').toUpperCase();

      if (remoteStatus === 'COMPLETED' || remoteStatus === 'NEEDS_REVIEW') {
        const detailRes = await fetchFn(`${baseUrl}/api/v1/images/${encodeURIComponent(imageId)}`, {
          method: 'GET',
          redirect: 'error',
          headers: { 'X-Api-Key': apiKey, Authorization: `Bearer ${apiKey}` },
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (!detailRes.ok) {
          throw new Error(`Failed fetching completed delivery URLs (HTTP ${detailRes.status})`);
        }
        const detailJson = await safeReadJson(detailRes);
        const detailData = (detailJson.data ?? detailJson) as Record<string, unknown>;
        const rawUrls = (detailData.urls ?? {}) as Record<string, unknown>;
        const delivery: PartnerImageDeliveryUrls = {
          originalUrl: typeof rawUrls.originalUrl === 'string' ? rawUrls.originalUrl : null,
          generatedUrl: typeof rawUrls.generatedUrl === 'string' ? rawUrls.generatedUrl : null,
          thumbnailUrl: typeof rawUrls.thumbnailUrl === 'string' ? rawUrls.thumbnailUrl : null,
          urlExpiresAt: typeof rawUrls.urlExpiresAt === 'string' ? rawUrls.urlExpiresAt : null,
        };

        const archived = config.persistOutput
          ? await config.persistOutput({
              imageId,
              status: remoteStatus,
              delivery,
              docRef,
            })
          : undefined;

        const mappedStatus = remoteStatus === 'NEEDS_REVIEW' ? 'needs_review' : 'completed';
        await docRef.update({
          photoStatus: mappedStatus,
          studioImageId: imageId,
          studioDelivery: delivery,
          ...(archived ? { studioArchivedOutput: archived } : {}),
          studioError: null,
        });
        return { status: mappedStatus, imageId };
      }

      if (remoteStatus === 'CANCELLED') {
        await docRef.update({
          photoStatus: 'cancelled',
          studioImageId: imageId,
          studioError: 'Job was cancelled',
        });
        return { status: 'cancelled', imageId };
      }

      if (remoteStatus === 'FAILED') {
        const reason =
          (typeof statusData.errorMessage === 'string' && statusData.errorMessage) ||
          (typeof statusData.failureReason === 'string' && statusData.failureReason) ||
          'Studio generation failed';
        throw new Error(reason);
      }
    }

    await docRef.update({
      photoStatus: 'processing',
      studioImageId: imageId,
    });
    return { status: 'processing', imageId };
  } catch (err) {
    await docRef.update({
      photoStatus: 'failed',
      studioError: sanitizeStudioError(err),
    });
    return { status: 'failed' };
  }
}
