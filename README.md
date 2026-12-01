# `@85mm/firestore-studio` — Cloud Firestore Studio Trigger Kit

Drop-in **Cloud Functions for Firebase v2 + Cloud Firestore** trigger kit for [85mm.ai](https://85mm.ai) (`85mm.ai Photo Studio`). Whenever a product document transitions to `photoStatus: "queued"`, the trigger claims it atomically, calls `https://85mm.ai/api/v1/images/generate` with an RFC 4122 UUID v5 `Idempotency-Key`, polls `/api/v1/images/:id/status`, and hands the completed 300 DPI delivery URLs (`originalUrl`, `generatedUrl`, `thumbnailUrl`, `urlExpiresAt`) to your `persistOutput` hook for permanent Cloud Storage archival.

> **Plans & Access:** Included with every paid **85mm.ai** plan — spend your studio credits across the web studio, Batch Studio, Google Sheets Add-on, Chrome Extension, and Cloud Functions however you wish. Explore plans at [https://85mm.ai](https://85mm.ai).
> **Why Functions v2 instead of `extensions.dev`?** Google paused new third-party publishers on Firebase Extensions Hub and is shutting down Firebase Extensions on March 31, 2027.

## Install

```bash
npm install github:winemixedia/85mm-firestore-studio
```

## Production Security Checklist

1. **Always configure `allowedSourceHosts`** when using `sourceImageUrl` (fail-closed SSRF guard blocks DNS rebinding, IPv6-mapped IPv4, CGNAT, and GCP metadata `169.254.169.254` / `fd20:ce::254`).
2. **Archive outputs permanently via `persistOutput`:** 85mm Partner API delivery URLs are 60-minute V4 signed URLs (`urlExpiresAt`). Copy `delivery.generatedUrl` into your own permanent Cloud Storage bucket inside `persistOutput` before serving to storefront customers.
3. **Lock client writes in your Firestore Security Rules:** Prevent end-users from writing `photoStatus`, `generationRev`, `brandId`, `workspaceId`, `projectId`, `studioDelivery`, or `studioArchivedOutput`.

## Quickstart (`functions/src/index.ts`)

```ts
import { getFirestore } from 'firebase-admin/firestore';
import { onDocumentWritten } from 'firebase-functions/v2/firestore';
import { defineSecret } from 'firebase-functions/params';
import { processFirestoreProductShoot } from '@85mm/firestore-studio';

const apiKey = defineSecret('EIGHTYFIVEMM_API_KEY');
const db = getFirestore();

export const shootProductOnQueued = onDocumentWritten(
  { document: 'products/{productId}', secrets: [apiKey], timeoutSeconds: 300 },
  async (event) => {
    const after = event.data?.after;
    if (!after?.exists) return;

    await processFirestoreProductShoot({
      firebaseProjectId: process.env.GOOGLE_CLOUD_PROJECT ?? process.env.GCLOUD_PROJECT ?? 'unknown',
      docRef: after.ref,
      data: after.data(),
      config: {
        apiKey: apiKey.value(),
        workspaceId: 'ws_your_enterprise_workspace',
        allowedSourceHosts: ['storage.googleapis.com'],
        claimQueuedDocument: async (_ref) =>
          db.runTransaction(async (tx) => {
            const snap = await tx.get(after.ref);
            if (snap.get('photoStatus') !== 'queued') return false;
            tx.update(after.ref, { photoStatus: 'processing', studioError: null });
            return true;
          }),
        persistOutput: async ({ imageId, delivery }) => {
          // Copy delivery.generatedUrl into your permanent GCS bucket before 60-min expiry
          return { archivedImageId: imageId, signedExpiresAt: delivery.urlExpiresAt };
        },
      },
    });
  },
);
```
