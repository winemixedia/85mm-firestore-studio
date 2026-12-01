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
import https from 'node:https';
export type AcceptedImageMime = 'image/jpeg' | 'image/png' | 'image/webp' | 'image/heic' | 'image/heif';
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
export type DnsLookupFn = (hostname: string) => Promise<Array<{
    address: string;
    family: number;
}>>;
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
/** Matches `PRODUCT_IMAGE_MAX_SIZE_MB = 20` in `85mm/shared/src/image-generation-constants.ts`. */
export declare const MAX_SOURCE_IMAGE_BYTES: number;
export declare function validateEnterpriseApiKey(rawKey: string | undefined | null): string;
export declare function validateApiBaseUrl(rawUrl: string | undefined): string;
export declare function normalizeSourceMimeType(raw?: string | null): AcceptedImageMime;
export declare function sniffImageMimeFromMagicBytes(buf: Uint8Array): AcceptedImageMime | null;
/**
 * Derive a deterministic RFC 4122 UUID v5 string (passes `85mm` `idempotency.ts` `UUID_RE`)
 * from the full Firestore document path (`docRef.path`) + Firebase project ID + revision.
 */
export declare function buildDeterministicUuidV5IdempotencyKey(firebaseProjectId: string, docPath: string, generationRev?: number): string;
export declare function isPrivateOrReservedIp(rawAddress: string): boolean;
export interface SafeResolvedSourceUrl {
    url: URL;
    hostname: string;
    pinnedIp: string;
    family: 4 | 6;
}
export declare function assertSafeHttpsSourceUrl(args: {
    rawUrl: string;
    allowedSourceHosts?: readonly string[];
    allowUnrestrictedPublicHosts?: boolean;
    dnsLookupImpl?: DnsLookupFn;
}): Promise<SafeResolvedSourceUrl>;
/**
 * Download an HTTPS source image while pinning the TCP socket strictly to the
 * pre-validated IP address returned by `assertSafeHttpsSourceUrl` (eliminates
 * DNS-rebinding TOCTOU between DNS check and socket connect), preserving TLS SNI,
 * forbidding redirects, and enforcing a hard streaming byte ceiling.
 */
export declare function fetchPinnedHttpsSourceImage(args: {
    resolved: SafeResolvedSourceUrl;
    timeoutMs: number;
    maxBytes?: number;
    requestImpl?: typeof https.request;
}): Promise<Buffer>;
/**
 * Core processor invoked from a customer's `onDocumentWritten` / `onDocumentCreated`
 * Cloud Functions v2 Firestore trigger.
 */
export declare function processFirestoreProductShoot(args: {
    firebaseProjectId: string;
    docRef: FirestoreDocRefLike;
    data: FirestoreProductPhotoDoc | undefined;
    config: FirestoreStudioTriggerConfig;
}): Promise<{
    status: 'skipped' | 'completed' | 'needs_review' | 'processing' | 'failed' | 'cancelled';
    imageId?: string;
}>;
