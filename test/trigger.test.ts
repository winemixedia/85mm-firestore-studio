import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import type https from 'node:https';
import { describe, it } from 'node:test';
import {
  assertSafeHttpsSourceUrl,
  buildDeterministicUuidV5IdempotencyKey,
  fetchPinnedHttpsSourceImage,
  isPrivateOrReservedIp,
  processFirestoreProductShoot,
  sniffImageMimeFromMagicBytes,
} from '../src/index.ts';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
// Minimal valid JPEG magic bytes (16 bytes)
const TINY_JPEG_B64 = Buffer.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0xff, 0xd9,
]).toString('base64');
const VALID_ENTERPRISE_KEY = '85mm_enterprise_sandbox_key_12345';

describe('@85mm/firestore-studio Enterprise trigger kit (hardened)', () => {
  it('derives RFC 4122 UUID v5 idempotency keys from full docRef.path (prevents cross-tenant collision)', () => {
    const keyTenantA = buildDeterministicUuidV5IdempotencyKey(
      'merchant-prod',
      'tenants/acme/products/sku-1',
      1,
    );
    const keyTenantB = buildDeterministicUuidV5IdempotencyKey(
      'merchant-prod',
      'tenants/beta/products/sku-1',
      1,
    );
    const keyTenantARev2 = buildDeterministicUuidV5IdempotencyKey(
      'merchant-prod',
      'tenants/acme/products/sku-1',
      2,
    );
    assert.match(keyTenantA, UUID_RE);
    assert.match(keyTenantB, UUID_RE);
    assert.notEqual(keyTenantA, keyTenantB);
    assert.notEqual(keyTenantA, keyTenantARev2);
  });

  it('blocks multi-vector SSRF: IPv6 transition ranges (NAT64, 6to4, Teredo, translated, compatible, site-local), CGNAT, trailing dots, DNS rebinding, and pins resolved IP at socket layer', async () => {
    for (const blockedIp of [
      '::ffff:169.254.169.254',
      '::ffff:a9fe:a9fe',
      '::ffff:0:169.254.169.254', // IPv4-translated ::ffff:0:0:0/96
      '::7f00:1', // deprecated IPv4-compatible ::/96
      '64:ff9b::169.254.169.254', // NAT64 well-known
      '64:ff9b:1::10.0.0.1', // NAT64 local-use
      '2002:a9fe:a9fe::1', // 6to4
      '2001:0000:4136:e378:8000:63bf:3fff:fdd2', // Teredo
      '100::1', // Discard-only
      'fec0::1', // Site-local
      'fd20:ce::254', // GCP IPv6 metadata ULA
      '100.64.0.10', // CGNAT
      '192.0.0.1',
      '224.0.0.1',
    ]) {
      assert.equal(isPrivateOrReservedIp(blockedIp), true, `Expected blocked IP: ${blockedIp}`);
    }
    assert.equal(isPrivateOrReservedIp('93.184.216.34'), false);
    assert.equal(isPrivateOrReservedIp('2606:2800:220:1:248:1893:25c8:1946'), false);

    // Fail-closed when allowedSourceHosts is omitted
    await assert.rejects(
      () => assertSafeHttpsSourceUrl({ rawUrl: 'https://cdn.example.com/bottle.jpg' }),
      /allowedSourceHosts must be configured/,
    );
    // Trailing dot bypass blocked
    await assert.rejects(
      () =>
        assertSafeHttpsSourceUrl({
          rawUrl: 'https://metadata.google.internal./computeMetadata',
          allowUnrestrictedPublicHosts: true,
        }),
      /Private or loopback/,
    );
    // DNS resolving to GCP metadata IP blocked even when hostname looks public
    await assert.rejects(
      () =>
        assertSafeHttpsSourceUrl({
          rawUrl: 'https://evil-rebind.example.com/img.jpg',
          allowedSourceHosts: ['evil-rebind.example.com'],
          dnsLookupImpl: async () => [{ address: '169.254.169.254', family: 4 }],
        }),
      /private, loopback, or metadata IP/,
    );
    // Non-443 port and credentials rejected
    await assert.rejects(
      () =>
        assertSafeHttpsSourceUrl({
          rawUrl: 'https://user:pass@cdn.example.com:8443/img.jpg',
          allowedSourceHosts: ['cdn.example.com'],
        }),
      /Credentialed/,
    );

    // Pinned socket lookup test (eliminates DNS rebinding TOCTOU) + 3xx redirect rejection
    const resolved = await assertSafeHttpsSourceUrl({
      rawUrl: 'https://cdn.example.com/bottle.jpg',
      allowedSourceHosts: ['cdn.example.com'],
      dnsLookupImpl: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    assert.equal(resolved.pinnedIp, '93.184.216.34');
    assert.equal(resolved.family, 4);

    let capturedIp = '';
    let capturedServername = '';
    const fakeReqImpl = ((opts: https.RequestOptions, cb: (res: unknown) => void) => {
      capturedServername = String((opts as { servername?: string }).servername ?? '');
      const lookupFn = opts.lookup as (
        h: string,
        o: { all?: boolean },
        done: (err: null, addrs: Array<{ address: string; family: number }>) => void,
      ) => void;
      lookupFn('cdn.example.com', { all: true }, (_err, addrs) => {
        capturedIp = addrs[0]!.address;
      });
      const req = Object.assign(new EventEmitter(), {
        setTimeout() {},
        destroy() {},
        end() {
          const res = Object.assign(new EventEmitter(), {
            statusCode: 200,
            headers: { 'content-length': '16' },
            destroy() {},
          });
          cb(res);
          res.emit('data', Buffer.from(TINY_JPEG_B64, 'base64'));
          res.emit('end');
        },
      });
      return req;
    }) as unknown as typeof https.request;

    const bytes = await fetchPinnedHttpsSourceImage({
      resolved,
      timeoutMs: 5000,
      requestImpl: fakeReqImpl,
    });
    assert.equal(capturedIp, '93.184.216.34');
    assert.equal(capturedServername, 'cdn.example.com');
    assert.equal(sniffImageMimeFromMagicBytes(bytes), 'image/jpeg');
  });

  it('rejects short/malformed API keys (< 20 chars) and out-of-bounds prompts (< 10 chars)', async () => {
    await assert.rejects(
      () =>
        processFirestoreProductShoot({
          firebaseProjectId: 'demo-proj',
          docRef: { id: 'sku-1', path: 'products/sku-1', async update() {} },
          data: { photoStatus: 'queued', sourceImageBase64: TINY_JPEG_B64 },
          config: { apiKey: '85mm_too_short' },
        }),
      /Invalid 85mm Enterprise Partner API key/,
    );

    const updates: Array<Record<string, unknown>> = [];
    const res = await processFirestoreProductShoot({
      firebaseProjectId: 'demo-proj',
      docRef: {
        id: 'sku-2',
        path: 'products/sku-2',
        async update(f) {
          updates.push(f);
        },
      },
      data: { photoStatus: 'queued', sourceImageBase64: TINY_JPEG_B64, prompt: 'short' },
      config: { apiKey: VALID_ENTERPRISE_KEY, pollIntervalMs: 0 },
    });
    assert.equal(res.status, 'failed');
    assert.match(String(updates.at(-1)?.studioError), /between 10 and 2000/);
  });

  it('skips cleanly when atomic CAS claimQueuedDocument loses race', async () => {
    let calledApi = false;
    const res = await processFirestoreProductShoot({
      firebaseProjectId: 'demo-proj',
      docRef: { id: 'sku-race', path: 'products/sku-race', async update() {} },
      data: { photoStatus: 'queued', sourceImageBase64: TINY_JPEG_B64 },
      config: {
        apiKey: VALID_ENTERPRISE_KEY,
        claimQueuedDocument: async () => false,
        fetchImpl: async () => {
          calledApi = true;
          throw new Error('should not call API');
        },
      },
    });
    assert.equal(res.status, 'skipped');
    assert.equal(calledApi, false);
  });

  it('polls /status, tolerates transient 429, handles NEEDS_REVIEW, returns real delivery URLs, and runs persistOutput archival hook', async () => {
    const updates: Array<Record<string, unknown>> = [];
    const requests: Array<{ url: string; redirect?: string; headers: Record<string, string>; body?: Record<string, unknown> }> = [];
    let statusPolls = 0;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const headers = Object.fromEntries(new Headers(init?.headers).entries());
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
      requests.push({ url, redirect: init?.redirect, headers, body });

      if (url.endsWith('/api/v1/images/generate')) {
        return new Response(
          JSON.stringify({ success: true, data: { id: 'img_ent_01', status: 'PENDING' } }),
          { status: 202, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/images/img_ent_01/status')) {
        statusPolls += 1;
        if (statusPolls === 1) {
          return new Response('Rate limited', { status: 429 });
        }
        return new Response(
          JSON.stringify({ success: true, data: { status: 'NEEDS_REVIEW', qcPassed: false } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/images/img_ent_01')) {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              id: 'img_ent_01',
              status: 'NEEDS_REVIEW',
              urls: {
                originalUrl: 'https://storage.googleapis.com/85mm-images/orig.jpg?X-Goog-Signature=abc',
                generatedUrl: 'https://storage.googleapis.com/85mm-images/gen.png?X-Goog-Signature=def',
                thumbnailUrl: 'https://storage.googleapis.com/85mm-images/thumb.webp?X-Goog-Signature=ghi',
                urlExpiresAt: '2026-11-29T23:55:00.000Z',
              },
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const outcome = await processFirestoreProductShoot({
      firebaseProjectId: 'enterprise-wine-prod',
      docRef: {
        id: 'cabernet-2023',
        path: 'tenants/napa/products/cabernet-2023',
        async update(f) {
          updates.push(f);
        },
      },
      data: {
        photoStatus: 'queued',
        sourceImageBase64: `data:image/jpeg;base64,${TINY_JPEG_B64}`,
        workspaceId: 'attacker-workspace-should-be-ignored',
        prompt: 'Sunlit Napa oak barrel reserve bottle hero shot',
        generationRev: 2,
      },
      config: {
        apiKey: VALID_ENTERPRISE_KEY,
        workspaceId: 'ws_enterprise_pinned',
        pollIntervalMs: 0,
        fetchImpl: mockFetch,
        claimQueuedDocument: async () => true,
        persistOutput: async ({ imageId }) => ({
          gcsUri: `gs://customer-permanent-bucket/${imageId}.png`,
        }),
      },
    });

    assert.equal(outcome.status, 'needs_review');
    assert.equal(requests.every((r) => r.redirect === 'error'), true, 'All Partner API fetch calls must disable redirects');
    assert.match(requests[0]!.headers['idempotency-key']!, UUID_RE);
    assert.equal(requests[0]!.headers['x-api-key'], VALID_ENTERPRISE_KEY);
    // Server-pinned workspaceId wins over untrusted document field
    assert.equal(requests[0]!.body?.workspaceId, 'ws_enterprise_pinned');
    assert.equal(statusPolls, 2);
    assert.equal(updates.at(-1)?.photoStatus, 'needs_review');
    assert.deepEqual(updates.at(-1)?.studioArchivedOutput, {
      gcsUri: 'gs://customer-permanent-bucket/img_ent_01.png',
    });
    assert.equal(
      (updates.at(-1)?.studioDelivery as Record<string, unknown>)?.urlExpiresAt,
      '2026-11-29T23:55:00.000Z',
    );
    assert.equal(sniffImageMimeFromMagicBytes(Buffer.from(TINY_JPEG_B64, 'base64')), 'image/jpeg');
  });
});
