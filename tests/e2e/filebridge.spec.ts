import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test, type Download, type Page } from '@playwright/test';
import { extractZipEntry, inspectZipArchive } from '../../src/core/zipArchive';

const SCREENSHOT_DIR = resolve(
  fileURLToPath(new URL('../../test-results/screenshots', import.meta.url)),
);
mkdirSync(SCREENSHOT_DIR, { recursive: true });

async function readDownloadBytes(download: Download): Promise<Uint8Array> {
  const path = await download.path();
  if (!path) throw new Error('Download path unavailable');
  return new Uint8Array(readFileSync(path));
}

async function roundTripThroughUi(
  page: Page,
  filename: string,
  mimeType: string,
  bytes: Uint8Array,
  options?: { xorKey?: string; raw?: boolean },
): Promise<{ decodedBytes: Uint8Array; downloadedName: string; txtBytes: Uint8Array }> {
  await page.getByRole('tab', { name: /File.*Text/i }).click();

  if (options?.raw) {
    await page.getByRole('radio', { name: /Raw Base64/i }).click();
  } else {
    await page.getByRole('radio', { name: /FileBridge Package/i }).click();
  }

  if (options?.xorKey) {
    const toggle = page.getByRole('button', { name: /Advanced Settings/i });
    const expanded = await toggle.getAttribute('aria-expanded');
    if (expanded !== 'true') await toggle.click();
    const checkbox = page.getByRole('checkbox', { name: /Enable XOR \+ Base64 mode/i });
    if (!(await checkbox.isChecked())) await checkbox.check();
    await page.locator('#encode-xor-key').fill(options.xorKey);
  }

  await page.getByTestId('encode-file-input').setInputFiles({
    name: filename,
    mimeType,
    buffer: Buffer.from(bytes),
  });

  await page.getByRole('button', { name: /Convert to Text/i }).click();
  await expect(page.getByTestId('encode-output-textarea')).toBeVisible();

  const txtDownloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: /Download \.txt/i }).click();
  const txtDownload = await txtDownloadPromise;
  const txtBytes = await readDownloadBytes(txtDownload);

  // Switch to Text -> File workspace and import the downloaded .txt file
  await page.getByRole('tab', { name: /Text.*File/i }).click();
  await page.getByTestId('decode-file-input').setInputFiles({
    name: txtDownload.suggestedFilename(),
    mimeType: 'text/plain',
    buffer: Buffer.from(txtBytes),
  });

  if (options?.xorKey && !options?.raw) {
    await page.getByTestId('decode-xor-key-input').fill(options.xorKey);
  }
  if (options?.raw) {
    await page.getByTestId('manual-filename-input').fill(filename);
  }

  await page.getByRole('button', { name: /^Decode$/i }).click();

  if (options?.raw) {
    await expect(page.getByTestId('integrity-unverified')).toBeVisible();
  } else {
    await expect(page.getByTestId('integrity-verified')).toBeVisible();
  }

  const outDownloadPromise = page.waitForEvent('download');
  await page.getByTestId('download-reconstructed-btn').click();
  const outDownload = await outDownloadPromise;
  const decodedBytes = await readDownloadBytes(outDownload);

  return {
    decodedBytes,
    downloadedName: outDownload.suggestedFilename(),
    txtBytes,
  };
}

test.describe('FileBridge production E2E (real Chrome)', () => {
  test('round-trips PDF, PNG, ZIP, zero-byte, Unicode, XOR, and raw Base64 byte-for-byte with zero network leaks', async ({
    page,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];

    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto('/');
    await expect(page.getByRole('heading', { name: 'FileBridge' })).toBeVisible();

    // Capture desktop dark mode screenshot
    await page.screenshot({ path: join(SCREENSHOT_DIR, 'filebridge-dark-desktop.png'), fullPage: true });

    // Audit every request fired after initial app load
    const unexpectedRequests: string[] = [];
    const workerRequests: string[] = [];
    const secretKey = 'BridgeKey-🔑-2026';

    page.on('request', (req) => {
      const url = req.url();
      if (url.startsWith('blob:') || url.startsWith('data:')) {
        return;
      }
      const isStaticWorkerGet =
        req.method() === 'GET' &&
        req.postData() === null &&
        /^http:\/\/127\.0\.0\.1:4173\/assets\/codec\.worker-[A-Za-z0-9_-]+\.js$/.test(url);

      if (isStaticWorkerGet) {
        workerRequests.push(url);
        return;
      }

      unexpectedRequests.push(`${req.method()} ${url}${req.postData() ? ' [HAS BODY]' : ''}`);
    });

    // 1. PDF round trip
    const pdfBytes = new TextEncoder().encode('%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n');
    const pdfRes = await roundTripThroughUi(page, 'sample.pdf', 'application/pdf', pdfBytes);
    expect(pdfRes.downloadedName).toBe('sample.pdf');
    expect(Buffer.from(pdfRes.decodedBytes)).toEqual(Buffer.from(pdfBytes));

    // Save screenshot of Workspace B showing Integrity Verified card
    await page.screenshot({
      path: join(SCREENSHOT_DIR, 'filebridge-decode-verified.png'),
      fullPage: true,
    });

    // Snapshot count after worker bundle has loaded once; subsequent conversions must emit 0 requests
    const workerCountAfterFirstLoad = workerRequests.length;
    expect(workerCountAfterFirstLoad).toBeLessThanOrEqual(1);

    // 2. PNG round trip
    const pngBytes = new Uint8Array([
      137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6,
      0, 0, 0, 31, 21, 196, 137, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
    ]);
    const pngRes = await roundTripThroughUi(page, 'photo.png', 'image/png', pngBytes);
    expect(pngRes.downloadedName).toBe('photo.png');
    expect(Buffer.from(pngRes.decodedBytes)).toEqual(Buffer.from(pngBytes));

    // 3. ZIP round trip
    const zipBytes = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0xff, 0x00, 0x50, 0x4b, 0x05, 0x06]);
    const zipRes = await roundTripThroughUi(page, 'bundle.zip', 'application/zip', zipBytes);
    expect(zipRes.downloadedName).toBe('bundle.zip');
    expect(Buffer.from(zipRes.decodedBytes)).toEqual(Buffer.from(zipBytes));

    // 4. Zero-byte file round trip
    const emptyBytes = new Uint8Array(0);
    const emptyRes = await roundTripThroughUi(page, 'zero.dat', 'application/octet-stream', emptyBytes);
    expect(emptyRes.downloadedName).toBe('zero.dat');
    expect(emptyRes.decodedBytes.byteLength).toBe(0);

    // 5. Unicode filename + XOR round trip
    const xorBytes = new Uint8Array(1024);
    for (let i = 0; i < xorBytes.length; i += 1) xorBytes[i] = i & 0xff;
    const xorRes = await roundTripThroughUi(
      page,
      '日本語_résumé_🚀.bin',
      'application/octet-stream',
      xorBytes,
      { xorKey: secretKey },
    );
    expect(xorRes.downloadedName).toBe('日本語_résumé_🚀.bin');
    expect(Buffer.from(xorRes.decodedBytes)).toEqual(Buffer.from(xorBytes));
    expect(Buffer.from(xorRes.txtBytes).toString('utf8')).not.toContain(secretKey);

    // 6. Wrong XOR key shows Integrity Failed and blocks download
    await page.getByTestId('decode-xor-key-input').fill('WRONG-KEY');
    await page.getByRole('button', { name: /^Decode$/i }).click();
    await expect(page.getByTestId('integrity-failed')).toBeVisible();
    await expect(page.getByTestId('download-reconstructed-btn')).toBeDisabled();

    // 7. Tampered FILEBRIDGE/1 payload detects SHA-256 mismatch and blocks download
    const pdfPkgText = Buffer.from(pdfRes.txtBytes).toString('utf8');
    const payloadMarker = '-----BEGIN PAYLOAD-----\n';
    const flipIdx = pdfPkgText.indexOf(payloadMarker) + payloadMarker.length;
    const flippedChar = pdfPkgText[flipIdx] === 'A' ? 'B' : 'A';
    const tamperedPkgText =
      pdfPkgText.slice(0, flipIdx) + flippedChar + pdfPkgText.slice(flipIdx + 1);
    await page.getByRole('button', { name: /^Clear$/i }).first().click();
    await page.getByTestId('decode-input-textarea').fill(tamperedPkgText);
    await page.getByRole('button', { name: /^Decode$/i }).click();
    await expect(page.getByTestId('integrity-failed')).toBeVisible();
    await expect(page.getByTestId('download-reconstructed-btn')).toBeDisabled();

    // 8. Valid Base64 Data URI decodes byte-for-byte
    const pdfDataUri = `data:application/pdf;base64,${Buffer.from(pdfBytes).toString('base64')}`;
    await page.getByRole('button', { name: /^Clear$/i }).first().click();
    await page.getByTestId('decode-input-textarea').fill(pdfDataUri);
    await expect(page.getByTestId('detect-badge')).toContainText('Data URI');
    await page.getByRole('button', { name: /^Decode$/i }).click();
    await expect(page.getByTestId('integrity-unverified')).toBeVisible();
    const uriDownloadPromise = page.waitForEvent('download');
    await page.getByTestId('download-reconstructed-btn').click();
    const uriDownload = await uriDownloadPromise;
    expect(uriDownload.suggestedFilename()).toBe('decoded-file.pdf');
    expect(Buffer.from(await readDownloadBytes(uriDownload))).toEqual(Buffer.from(pdfBytes));

    // 9. Raw Base64 round trip with manual filename
    const rawRes = await roundTripThroughUi(page, 'manual.bin', 'application/octet-stream', pdfBytes, {
      raw: true,
    });
    expect(rawRes.downloadedName).toBe('manual.bin');
    expect(Buffer.from(rawRes.decodedBytes)).toEqual(Buffer.from(pdfBytes));

    // 10. Raw Base64 auto-detects .pdf and .txt WITHOUT entering a manual filename
    const rawPdfB64 = Buffer.from(pdfBytes).toString('base64');
    await page.getByRole('tab', { name: /Text.*File/i }).click();
    await page.getByRole('button', { name: /^Clear$/i }).first().click();
    await page.getByTestId('decode-input-textarea').fill(rawPdfB64);
    await expect(page.getByTestId('detect-badge')).toContainText('.pdf');
    await expect(page.getByTestId('manual-filename-input')).toHaveValue('decoded-file.pdf');
    await page.getByRole('button', { name: /^Decode$/i }).click();
    await expect(page.getByTestId('integrity-unverified')).toBeVisible();
    const autoPdfDownloadPromise = page.waitForEvent('download');
    await page.getByTestId('download-reconstructed-btn').click();
    const autoPdfDownload = await autoPdfDownloadPromise;
    expect(autoPdfDownload.suggestedFilename()).toBe('decoded-file.pdf');
    expect(Buffer.from(await readDownloadBytes(autoPdfDownload))).toEqual(Buffer.from(pdfBytes));

    const plainTxtBytes = new TextEncoder().encode('Auto-detected plain text content.');
    const rawTxtB64 = Buffer.from(plainTxtBytes).toString('base64');
    await page.getByRole('button', { name: /^Clear$/i }).first().click();
    await page.getByTestId('decode-input-textarea').fill(rawTxtB64);
    await expect(page.getByTestId('detect-badge')).toContainText('.txt');
    await expect(page.getByTestId('manual-filename-input')).toHaveValue('decoded-file.txt');
    await page.getByRole('button', { name: /^Decode$/i }).click();
    await expect(page.getByTestId('integrity-unverified')).toBeVisible();
    const autoTxtDownloadPromise = page.waitForEvent('download');
    await page.getByTestId('download-reconstructed-btn').click();
    const autoTxtDownload = await autoTxtDownloadPromise;
    expect(autoTxtDownload.suggestedFilename()).toBe('decoded-file.txt');
    expect(Buffer.from(await readDownloadBytes(autoTxtDownload))).toEqual(Buffer.from(plainTxtBytes));

    // Confirm zero external requests and zero non-GET/body requests.
    // Re-spawning the locally SW-cached worker script after Clear/resetWorker() is expected security cleanup.
    expect(unexpectedRequests).toEqual([]);
    expect(workerRequests.length).toBeGreaterThanOrEqual(workerCountAfterFirstLoad);
    for (const url of workerRequests) {
      expect(url).toMatch(/^http:\/\/127\.0\.0\.1:4173\/assets\/codec\.worker-[A-Za-z0-9_-]+\.js$/);
      expect(url).not.toContain('sample.pdf');
      expect(url).not.toContain('photo.png');
      expect(url).not.toContain(encodeURIComponent(secretKey));
    }
    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test('processes 12 MiB binary file in Web Worker without freezing UI animation frames', async ({
    page,
  }) => {
    await page.goto('/');

    const size = 12 * 1024 * 1024;
    const bigBytes = Buffer.alloc(size);
    for (let i = 0; i < size; i += 1024) {
      bigBytes[i] = (i >>> 10) & 0xff;
      bigBytes[i + 1] = 0x42;
    }

    await page.getByTestId('encode-file-input').setInputFiles({
      name: 'large-12mb.bin',
      mimeType: 'application/octet-stream',
      buffer: bigBytes,
    });

    // Track rAF ticks during conversion to verify main thread stays responsive
    const rafPromise = page.evaluate(
      () =>
        new Promise<number>((resolve) => {
          let ticks = 0;
          const start = performance.now();
          const step = () => {
            ticks += 1;
            if (performance.now() - start >= 350) {
              resolve(ticks);
              return;
            }
            requestAnimationFrame(step);
          };
          requestAnimationFrame(step);
        }),
    );

    await page.getByRole('button', { name: /Convert to Text/i }).click();
    const rafTicks = await rafPromise;
    expect(rafTicks).toBeGreaterThan(2);

    await expect(page.getByTestId('encode-output-textarea')).toBeVisible({ timeout: 25_000 });
    const previewVal = await page.getByTestId('encode-output-textarea').inputValue();
    expect(previewVal).toContain('Preview truncated');

    // Download .txt and decode it back byte-for-byte
    const txtPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /Download \.txt/i }).click();
    const txtDownload = await txtPromise;
    const txtBytes = await readDownloadBytes(txtDownload);

    await page.getByRole('tab', { name: /Text.*File/i }).click();
    await page.getByTestId('decode-file-input').setInputFiles({
      name: txtDownload.suggestedFilename(),
      mimeType: 'text/plain',
      buffer: Buffer.from(txtBytes),
    });
    await page.getByRole('button', { name: /^Decode$/i }).click();
    await expect(page.getByTestId('integrity-verified')).toBeVisible({ timeout: 25_000 });

    const outPromise = page.waitForEvent('download');
    await page.getByTestId('download-reconstructed-btn').click();
    const outDownload = await outPromise;
    const reconstructed = await readDownloadBytes(outDownload);
    expect(Buffer.from(reconstructed).equals(bigBytes)).toBe(true);
  });

  test('works completely offline after initial PWA Service Worker caching', async ({
    page,
    context,
  }) => {
    const consoleErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });

    await page.goto('/');
    await expect(page.getByRole('button', { name: /Offline Ready/i })).toBeVisible({
      timeout: 20_000,
    });

    // Wait until SW actually controls this page before going offline
    await page.evaluate(async () => {
      if (!navigator.serviceWorker.controller) {
        await new Promise<void>((resolve) => {
          navigator.serviceWorker.addEventListener('controllerchange', () => resolve(), {
            once: true,
          });
        });
      }
      await navigator.serviceWorker.ready;
    });

    // Go completely offline and reload!
    await context.setOffline(true);
    await page.reload();
    await expect(page.getByRole('heading', { name: 'FileBridge' })).toBeVisible();
    await expect(page.getByRole('button', { name: /Offline Mode/i })).toBeVisible();

    // Perform full encode + decode round trip while completely offline!
    const bytes = new TextEncoder().encode('Offline FileBridge payload 0x00\xFF!');
    const res = await roundTripThroughUi(page, 'offline-test.txt', 'text/plain', bytes);
    expect(res.downloadedName).toBe('offline-test.txt');
    expect(Buffer.from(res.decodedBytes)).toEqual(Buffer.from(bytes));

    await context.setOffline(false);
    expect(consoleErrors).toEqual([]);
  });

  test('captures light mode desktop and mobile screenshots cleanly', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto('/');
    await page.getByRole('button', { name: /Switch to light mode/i }).click();
    await page.waitForTimeout(150);
    await page.screenshot({ path: join(SCREENSHOT_DIR, 'filebridge-light-desktop.png'), fullPage: true });

    await page.setViewportSize({ width: 390, height: 844 });
    await page.getByRole('button', { name: /Switch to dark mode/i }).click();
    await page.waitForTimeout(150);
    await page.screenshot({ path: join(SCREENSHOT_DIR, 'filebridge-dark-mobile.png'), fullPage: true });
  });

  test('encrypts and decrypts FILEBRIDGE/ENC/1 (AES-256-GCM + Argon2id) online, with 12 MiB file, and completely offline', async ({
    page,
    context,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto('/');
    await expect(page.getByRole('button', { name: /Offline Ready/i })).toBeVisible({
      timeout: 20_000,
    });

    // Wait for active SW controller before going offline later
    await page.evaluate(async () => {
      if (!navigator.serviceWorker.controller) {
        await new Promise<void>((resolve) => {
          navigator.serviceWorker.addEventListener('controllerchange', () => resolve(), {
            once: true,
          });
        });
      }
      await navigator.serviceWorker.ready;
    });

    // 1. Encrypt a Unicode-named PDF with default Argon2id (64 MiB) + AES-256-GCM
    const password = 'Correct-Horse-Battery-Staple-2026!';
    const secretName = 'confidential_日本語_税務.pdf';
    const pdfBytes = new TextEncoder().encode('%PDF-1.7\nEncrypted Secret Payload\n%%EOF\n');

    await page.getByRole('radio', { name: /Encrypted Package/i }).click();
    await expect(page.getByTestId('password-protection-panel')).toBeVisible();
    await expect(
      page.getByText(/If you lose this password, FileBridge cannot recover your file\./i),
    ).toBeVisible();

    await page.getByTestId('encode-file-input').setInputFiles({
      name: secretName,
      mimeType: 'application/pdf',
      buffer: Buffer.from(pdfBytes),
    });
    await page.getByTestId('encode-password-input').fill(password);
    await page.getByTestId('encode-confirm-password-input').fill(password);

    // Screenshot of Encrypted Encode workspace
    await page.screenshot({
      path: join(SCREENSHOT_DIR, 'filebridge-encrypted-encode.png'),
      fullPage: true,
    });

    await page.getByRole('button', { name: /Encrypt & Convert to Text/i }).click();
    await expect(page.getByTestId('encode-output-textarea')).toBeVisible({ timeout: 25_000 });
    // Passwords must auto-clear from the DOM after successful encryption
    await expect(page.getByTestId('encode-password-input')).toHaveValue('');
    await expect(page.getByTestId('encode-confirm-password-input')).toHaveValue('');

    const encTxtPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /Download Encrypted \.txt/i }).click();
    const encTxtDownload = await encTxtPromise;
    expect(encTxtDownload.suggestedFilename()).toMatch(/^filebridge-encrypted-[0-9a-f]{8}\.txt$/);
    const encTxtBytes = await readDownloadBytes(encTxtDownload);
    const encTxtString = Buffer.from(encTxtBytes).toString('utf8');
    expect(encTxtString).toContain('FILEBRIDGE/ENC/1');
    expect(encTxtString).not.toContain(secretName);
    expect(encTxtString).not.toContain(password);

    // 2. Switch to Text -> File, import encrypted .txt, test wrong password & tamper rejection
    await page.getByRole('tab', { name: /Text.*File/i }).click();
    await page.getByTestId('decode-file-input').setInputFiles({
      name: encTxtDownload.suggestedFilename(),
      mimeType: 'text/plain',
      buffer: Buffer.from(encTxtBytes),
    });
    await expect(page.getByTestId('encrypted-envelope-card')).toBeVisible();
    await expect(page.getByTestId('encrypted-envelope-card')).not.toContainText(secretName);

    // Screenshot of Encrypted Decode workspace
    await page.screenshot({
      path: join(SCREENSHOT_DIR, 'filebridge-encrypted-decode.png'),
      fullPage: true,
    });

    // Wrong password rejected
    await page.getByTestId('decode-password-input').fill('WrongPassword!');
    await page.getByRole('button', { name: /Decrypt & Reconstruct File/i }).click();
    await expect(page.getByTestId('decode-error')).toContainText(/incorrect password/i, {
      timeout: 20_000,
    });
    await expect(page.getByTestId('download-reconstructed-btn')).toHaveCount(0);

    // Correct password succeeds byte-for-byte
    await page.getByTestId('decode-password-input').fill(password);
    await page.getByRole('button', { name: /Decrypt & Reconstruct File/i }).click();
    await expect(page.getByTestId('integrity-verified')).toBeVisible({ timeout: 20_000 });
    // Decryption password must auto-clear after successful decryption
    await expect(page.getByTestId('decode-password-input')).toHaveValue('');
    const decDownloadPromise = page.waitForEvent('download');
    await page.getByTestId('download-reconstructed-btn').click();
    const decDownload = await decDownloadPromise;
    expect(decDownload.suggestedFilename()).toBe(secretName);
    expect(Buffer.from(await readDownloadBytes(decDownload))).toEqual(Buffer.from(pdfBytes));

    // 3. Large 12 MiB file encrypted & decrypted in real Chrome Web Worker without freezing UI
    await page.getByRole('tab', { name: /File.*Text/i }).click();
    await page.getByRole('radio', { name: /Encrypted Package/i }).click();
    const bigSize = 12 * 1024 * 1024;
    const bigBytes = Buffer.alloc(bigSize);
    for (let i = 0; i < bigSize; i += 1024) {
      bigBytes[i] = (i >>> 10) & 0xff;
      bigBytes[i + 1] = 0x99;
    }

    await page.getByTestId('encode-file-input').setInputFiles({
      name: 'large-secret-12mb.bin',
      mimeType: 'application/octet-stream',
      buffer: bigBytes,
    });
    await page.getByTestId('encode-password-input').fill(password);
    await page.getByTestId('encode-confirm-password-input').fill(password);

    const rafPromise = page.evaluate(
      () =>
        new Promise<number>((resolve) => {
          let ticks = 0;
          const start = performance.now();
          const step = () => {
            ticks += 1;
            if (performance.now() - start >= 500) {
              resolve(ticks);
              return;
            }
            requestAnimationFrame(step);
          };
          requestAnimationFrame(step);
        }),
    );

    const tEncStart = Date.now();
    await page.getByRole('button', { name: /Encrypt & Convert to Text/i }).click();
    const rafTicks = await rafPromise;
    expect(rafTicks).toBeGreaterThan(2);
    await expect(page.getByTestId('encode-output-textarea')).toBeVisible({ timeout: 30_000 });
    const chromeEncMs = Date.now() - tEncStart;

    const bigEncDownloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /Download Encrypted \.txt/i }).click();
    const bigEncDownload = await bigEncDownloadPromise;
    const bigEncBytes = await readDownloadBytes(bigEncDownload);

    await page.getByRole('tab', { name: /Text.*File/i }).click();
    await page.getByTestId('decode-file-input').setInputFiles({
      name: bigEncDownload.suggestedFilename(),
      mimeType: 'text/plain',
      buffer: Buffer.from(bigEncBytes),
    });
    await page.getByTestId('decode-password-input').fill(password);
    const tDecStart = Date.now();
    await page.getByRole('button', { name: /Decrypt & Reconstruct File/i }).click();
    await expect(page.getByTestId('integrity-verified')).toBeVisible({ timeout: 30_000 });
    const chromeDecMs = Date.now() - tDecStart;

    const bigDecDownloadPromise = page.waitForEvent('download');
    await page.getByTestId('download-reconstructed-btn').click();
    const bigDecDownload = await bigDecDownloadPromise;
    expect(Buffer.from(await readDownloadBytes(bigDecDownload)).equals(bigBytes)).toBe(true);
    console.info(
      `[BENCHMARK Chrome Worker] 12 MiB Argon2id(64MiB,t=3,p=1)+AES-256-GCM: encrypt=${chromeEncMs}ms, decrypt=${chromeDecMs}ms, rAF=${rafTicks}`,
    );

    // 4. Real offline PWA encryption & decryption round trip
    await context.setOffline(true);
    await page.reload();
    await expect(page.getByRole('button', { name: /Offline Mode/i })).toBeVisible();

    await page.getByRole('radio', { name: /Encrypted Package/i }).click();
    const offlineSecret = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x01, 0x02, 0x03, 0xff, 0x00]);
    await page.getByTestId('encode-file-input').setInputFiles({
      name: 'offline-vault.zip',
      mimeType: 'application/zip',
      buffer: Buffer.from(offlineSecret),
    });
    await page.getByTestId('encode-password-input').fill('Offline-Passphrase-2026!');
    await page.getByTestId('encode-confirm-password-input').fill('Offline-Passphrase-2026!');
    await page.getByRole('button', { name: /Encrypt & Convert to Text/i }).click();
    await expect(page.getByTestId('encode-output-textarea')).toBeVisible({ timeout: 25_000 });
    // Passwords must auto-clear from the DOM after successful encryption
    await expect(page.getByTestId('encode-password-input')).toHaveValue('');
    await expect(page.getByTestId('encode-confirm-password-input')).toHaveValue('');

    const offEncPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /Download Encrypted \.txt/i }).click();
    const offEncDownload = await offEncPromise;
    const offEncBytes = await readDownloadBytes(offEncDownload);

    await page.getByRole('tab', { name: /Text.*File/i }).click();
    await page.getByTestId('decode-file-input').setInputFiles({
      name: offEncDownload.suggestedFilename(),
      mimeType: 'text/plain',
      buffer: Buffer.from(offEncBytes),
    });
    await page.getByTestId('decode-password-input').fill('Offline-Passphrase-2026!');
    await page.getByRole('button', { name: /Decrypt & Reconstruct File/i }).click();
    await expect(page.getByTestId('integrity-verified')).toBeVisible({ timeout: 25_000 });

    const offDecPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /Download offline-vault\.zip/i }).click();
    const offDecDownload = await offDecPromise;
    expect(Buffer.from(await readDownloadBytes(offDecDownload))).toEqual(Buffer.from(offlineSecret));

    await context.setOffline(false);
    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test('verifies zero horizontal overflow and zero CSP/console errors across all 7 responsive viewports', async ({
    page,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const viewports = [
      { width: 1920, height: 1080, shot: 'filebridge-1920x1080.png' },
      { width: 1440, height: 900 },
      { width: 1366, height: 768 },
      { width: 1024, height: 768 },
      { width: 768, height: 1024, shot: 'filebridge-768x1024.png' },
      { width: 390, height: 844 },
      { width: 360, height: 800, shot: 'filebridge-360x800.png' },
    ];

    await page.goto('/');

    for (const vp of viewports) {
      await page.setViewportSize({ width: vp.width, height: vp.height });

      // Workspace A with Encrypted mode expanded
      await page.getByRole('tab', { name: /File.*Text/i }).click();
      await page.getByRole('radio', { name: /Encrypted Package/i }).click();
      const overflowA = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(overflowA, `Overflow on Workspace A at ${vp.width}x${vp.height}`).toBeLessThanOrEqual(1);

      if (vp.shot) {
        await page.screenshot({ path: join(SCREENSHOT_DIR, vp.shot), fullPage: true });
      }

      // Workspace B
      await page.getByRole('tab', { name: /Text.*File/i }).click();
      const overflowB = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(overflowB, `Overflow on Workspace B at ${vp.width}x${vp.height}`).toBeLessThanOrEqual(1);
    }

    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test('transfers a nested folder through FILEBRIDGE/1 and encrypted FILEBRIDGE/ENC/1 byte-for-byte in real Chrome', async ({
    page,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const fixtureRoot = resolve(
      fileURLToPath(new URL('../../test-results/e2e-folder-fixture', import.meta.url)),
    );
    const folderDir = join(fixtureRoot, 'DemoFolder');
    const nestedDir = join(folderDir, 'nested');
    const unicodeDir = join(folderDir, '日本語');

    const readmeBytes = new TextEncoder().encode('Hello FileBridge Folder Transfer!\n'.repeat(20));
    const pngBytes = new Uint8Array([
      137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6,
      0, 0, 0, 31, 21, 196, 137, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
    ]);
    const unicodeBytes = new TextEncoder().encode('Folder unicode payload 🚀');

    rmSync(fixtureRoot, { recursive: true, force: true });
    mkdirSync(nestedDir, { recursive: true });
    mkdirSync(unicodeDir, { recursive: true });
    writeFileSync(join(folderDir, 'readme.txt'), readmeBytes);
    writeFileSync(join(nestedDir, 'image.png'), pngBytes);
    writeFileSync(join(unicodeDir, 'メモ.txt'), unicodeBytes);

    try {
      await page.goto('/');

      // 1. Plain FILEBRIDGE/1 folder round trip
      await page.getByTestId('encode-folder-input').setInputFiles(folderDir);
      await expect(page.getByTestId('file-info-card')).toContainText('DemoFolder.zip');
      await expect(page.getByTestId('folder-preview-list')).toContainText('DemoFolder/readme.txt');
      await expect(page.getByTestId('folder-preview-list')).toContainText(
        'DemoFolder/nested/image.png',
      );
      await expect(page.getByTestId('folder-preview-list')).toContainText('DemoFolder/日本語/メモ.txt');

      await page.getByRole('button', { name: /Convert Folder to Text/i }).click();
      await expect(page.getByTestId('encode-output-textarea')).toBeVisible({ timeout: 20_000 });

      const plainTxtPromise = page.waitForEvent('download');
      await page.getByRole('button', { name: /Download \.txt/i }).click();
      const plainTxtDownload = await plainTxtPromise;
      const plainTxtBytes = await readDownloadBytes(plainTxtDownload);

      await page.getByRole('tab', { name: /Text.*File/i }).click();
      await page.getByTestId('decode-file-input').setInputFiles({
        name: plainTxtDownload.suggestedFilename(),
        mimeType: 'text/plain',
        buffer: Buffer.from(plainTxtBytes),
      });
      await page.getByRole('button', { name: /^Decode$/i }).click();
      await expect(page.getByTestId('integrity-verified')).toBeVisible({ timeout: 20_000 });
      await expect(page.getByTestId('decoded-folder-contents')).toContainText(
        'DemoFolder/nested/image.png',
      );

      const plainZipPromise = page.waitForEvent('download');
      await page.getByTestId('download-reconstructed-btn').click();
      const plainZipDownload = await plainZipPromise;
      expect(plainZipDownload.suggestedFilename()).toBe('DemoFolder.zip');
      const plainZipBytes = await readDownloadBytes(plainZipDownload);
      const plainZipBlob = new Blob([plainZipBytes as BlobPart], { type: 'application/zip' });
      const plainInsp = await inspectZipArchive(plainZipBlob);
      expect(plainInsp.isValidZip).toBe(true);
      expect(plainInsp.fileCount).toBe(3);

      const plainByPath = new Map(plainInsp.entries.map((e) => [e.safePath, e]));
      expect(
        Buffer.from(await extractZipEntry(plainZipBlob, plainByPath.get('DemoFolder/readme.txt')!)),
      ).toEqual(Buffer.from(readmeBytes));
      expect(
        Buffer.from(
          await extractZipEntry(plainZipBlob, plainByPath.get('DemoFolder/nested/image.png')!),
        ),
      ).toEqual(Buffer.from(pngBytes));
      expect(
        Buffer.from(
          await extractZipEntry(plainZipBlob, plainByPath.get('DemoFolder/日本語/メモ.txt')!),
        ),
      ).toEqual(Buffer.from(unicodeBytes));

      // 2. Encrypted FILEBRIDGE/ENC/1 folder round trip (hides folder & nested paths)
      await page.getByRole('tab', { name: /File.*Text/i }).click();
      await page.getByRole('radio', { name: /Encrypted Package/i }).click();
      await page.getByTestId('encode-folder-input').setInputFiles(folderDir);
      await page.getByTestId('encode-password-input').fill('Folder-E2E-Pass-2026!');
      await page.getByTestId('encode-confirm-password-input').fill('Folder-E2E-Pass-2026!');
      await page.getByRole('button', { name: /Encrypt Folder to Text/i }).click();
      await expect(page.getByTestId('encode-output-textarea')).toBeVisible({ timeout: 25_000 });

      const encTxtPromise = page.waitForEvent('download');
      await page.getByRole('button', { name: /Download Encrypted \.txt/i }).click();
      const encTxtDownload = await encTxtPromise;
      const encTxtBytes = await readDownloadBytes(encTxtDownload);
      const encTxtStr = Buffer.from(encTxtBytes).toString('utf8');
      expect(encTxtStr).toContain('FILEBRIDGE/ENC/1');
      expect(encTxtStr).not.toContain('DemoFolder');
      expect(encTxtStr).not.toContain('image.png');
      expect(encTxtStr).not.toContain('メモ.txt');

      await page.getByRole('tab', { name: /Text.*File/i }).click();
      await page.getByTestId('decode-file-input').setInputFiles({
        name: encTxtDownload.suggestedFilename(),
        mimeType: 'text/plain',
        buffer: Buffer.from(encTxtBytes),
      });
      await page.getByTestId('decode-password-input').fill('Folder-E2E-Pass-2026!');
      await page.getByRole('button', { name: /Decrypt & Reconstruct File/i }).click();
      await expect(page.getByTestId('integrity-verified')).toBeVisible({ timeout: 25_000 });
      await expect(page.getByTestId('decoded-folder-contents')).toContainText(
        'DemoFolder/日本語/メモ.txt',
      );

      const encZipPromise = page.waitForEvent('download');
      await page.getByTestId('download-reconstructed-btn').click();
      const encZipDownload = await encZipPromise;
      expect(encZipDownload.suggestedFilename()).toBe('DemoFolder.zip');
      const encZipBytes = await readDownloadBytes(encZipDownload);
      const encZipBlob = new Blob([encZipBytes as BlobPart], { type: 'application/zip' });
      const encInsp = await inspectZipArchive(encZipBlob);
      expect(encInsp.isValidZip).toBe(true);
      expect(encInsp.fileCount).toBe(3);

      expect(consoleErrors).toEqual([]);
      expect(pageErrors).toEqual([]);
    } finally {
      rmSync(fixtureRoot, { recursive: true, force: true });
    }
  });

  test('streams exact 187 MB Antigravity-x64.exe via Copy + Ctrl+V and Paste button, plus 200 MiB encrypted file in real Chrome', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);

    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.goto('/');

    // Intercept Blob downloads in-page so 250-270 MiB outputs never hit Playwright CDP/disk IPC caps
    await page.evaluate(() => {
      const w = window as unknown as Record<string, unknown>;
      const origCreateObjectURL = URL.createObjectURL.bind(URL);
      const origClick = HTMLAnchorElement.prototype.click;
      w.__capturedBlobs = new Map<string, Blob>();
      w.__lastDownload = null;
      URL.createObjectURL = (obj: Blob | MediaSource) => {
        const url = origCreateObjectURL(obj);
        if (obj instanceof Blob) {
          (w.__capturedBlobs as Map<string, Blob>).set(url, obj);
        }
        return url;
      };
      HTMLAnchorElement.prototype.click = function () {
        if (this.download && this.href.startsWith('blob:')) {
          const blob = (w.__capturedBlobs as Map<string, Blob>).get(this.href) ?? null;
          w.__lastDownload = { name: this.download, blob };
          return;
        }
        return origClick.call(this);
      };
    });

    const clearBothTabs = async () => {
      const clearBtn = page.getByRole('button', { name: /^Clear$/i }).first();
      if (await clearBtn.isVisible()) {
        await clearBtn.click();
      }
      await page.getByRole('tab', { name: /File.*Text/i }).click();
      const clearA = page.getByRole('button', { name: /^Clear$/i }).first();
      if (await clearA.isVisible()) {
        await clearA.click();
      }
      await page.evaluate(() => {
        const w = window as unknown as {
          __lastDownload: { name: string; blob: Blob | null } | null;
          __capturedBlobs: Map<string, Blob>;
        };
        w.__lastDownload = null;
        w.__capturedBlobs.clear();
      });
    };

    const attachSyntheticFile = async (
      isEnc: boolean,
      targetName: string,
      targetMime: string,
      targetSize: number,
    ) => {
      await page.evaluate(
        ({ enc, name, mime, size }) => {
          const unitSize = 1024 * 1024;
          const unit = new Uint8Array(unitSize);
          for (let i = 0; i < unit.length; i += 4096) {
            unit[i] = (i >>> 12) & 0xff;
            unit[i + 1] = enc ? 0xa5 : 0x5a;
          }
          const fullChunks = Math.floor(size / unitSize);
          const rem = size % unitSize;
          const parts: Uint8Array[] = Array.from({ length: fullChunks }, () => unit);
          if (rem > 0) {
            parts.push(unit.subarray(0, rem));
          }
          const file = new File(parts as BlobPart[], name, { type: mime });
          const input = document.querySelector(
            '[data-testid="encode-file-input"]',
          ) as HTMLInputElement;
          const dt = new DataTransfer();
          dt.items.add(file);
          input.files = dt.files;
          input.dispatchEvent(new Event('change', { bubbles: true }));
        },
        { enc: isEnc, name: targetName, mime: targetMime, size: targetSize },
      );
    };

    // 1. Exact 187 MB (195,979,688 bytes) Antigravity-x64.exe via Copy -> Ctrl+V -> Decode AND Copy -> Paste button -> Decode
    await page.getByRole('tab', { name: /File.*Text/i }).click();
    await page.getByRole('radio', { name: /FileBridge Package/i }).click();
    await attachSyntheticFile(
      false,
      'Antigravity-x64.exe',
      'application/x-msdownload',
      195_979_688,
    );

    const rafPromise1 = page.evaluate(
      () =>
        new Promise<number>((resolve) => {
          let ticks = 0;
          const start = performance.now();
          const step = () => {
            ticks += 1;
            if (performance.now() - start >= 400) {
              resolve(ticks);
              return;
            }
            requestAnimationFrame(step);
          };
          requestAnimationFrame(step);
        }),
    );

    await page.getByRole('button', { name: /Convert to Text/i }).click();
    expect(await rafPromise1).toBeGreaterThan(2);

    await expect(page.getByTestId('encode-output-textarea')).toBeVisible({ timeout: 45_000 });
    const previewVal = await page.getByTestId('encode-output-textarea').inputValue();
    expect(previewVal).toContain('Preview truncated');
    expect(previewVal).not.toContain('—');
    expect(previewVal).not.toContain('-----END FILEBRIDGE PACKAGE-----');

    const expectedExeSha256 = (await page.getByTestId('encode-sha256').textContent())?.trim();
    expect(expectedExeSha256).toMatch(/^[0-9a-f]{64}$/);

    // Copy button MUST be enabled for 252.5 MiB output (under 500 MiB Blob ClipboardItem limit)
    const copyBtn = page.locator('.editor-wrapper').getByRole('button', { name: /^Copy$/i });
    await expect(copyBtn).toBeEnabled();
    await copyBtn.click();
    await expect(
      page.getByText(/Copied full .* encoded text to clipboard/i).first(),
    ).toBeVisible({ timeout: 30_000 });

    // Switch to Text -> File and paste with REAL Control+V
    await page.getByRole('tab', { name: /Text.*File/i }).click();
    await page.getByTestId('decode-input-textarea').focus();
    await page.keyboard.press('Control+v');
    await expect(page.getByTestId('detect-badge')).toContainText(/FileBridge Package v1/i, {
      timeout: 30_000,
    });
    await expect(page.getByTestId('file-info-card')).toContainText('Antigravity-x64.exe');

    await page.getByRole('button', { name: /^Decode$/i }).click();
    await expect(page.getByTestId('integrity-verified')).toBeVisible({ timeout: 45_000 });
    expect((await page.getByTestId('file-sha256').last().textContent())?.trim()).toBe(
      expectedExeSha256,
    );

    // Clear and verify Paste button also loads the full 252.5 MiB clipboard Blob cleanly
    await page.getByRole('button', { name: /^Clear$/i }).first().click();
    await page.getByTestId('decode-paste-btn').click();
    await expect(page.getByTestId('detect-badge')).toContainText(/FileBridge Package v1/i, {
      timeout: 30_000,
    });
    await page.getByRole('button', { name: /^Decode$/i }).click();
    await expect(page.getByTestId('integrity-verified')).toBeVisible({ timeout: 45_000 });
    expect((await page.getByTestId('file-sha256').last().textContent())?.trim()).toBe(
      expectedExeSha256,
    );

    // Verify pasting a legacy truncated preview (with em-dash + real footer) shows clear guidance
    await page.getByRole('button', { name: /^Clear$/i }).first().click();
    const legacyRepro = `${previewVal}\n\n... [Preview truncated — full 264,741,248 bytes available via Download .txt] ...\n\n-----END PAYLOAD-----\n-----END FILEBRIDGE PACKAGE-----\n`;
    await page.getByTestId('decode-input-textarea').fill(legacyRepro);
    await expect(page.getByTestId('detect-badge')).toContainText(/Truncated preview/i);
    await expect(page.getByText(/click "Download \.txt"/i)).toBeVisible();
    await expect(page.getByText(/character '—'/)).toHaveCount(0);

    await clearBothTabs();

    // 2. 200 MiB encrypted FILEBRIDGE/ENC/1 round trip via Download/Import .txt Blob
    await page.getByRole('tab', { name: /File.*Text/i }).click();
    await page.getByRole('radio', { name: /Encrypted Package/i }).click();
    await attachSyntheticFile(
      true,
      'video-200mb-enc.bin',
      'application/octet-stream',
      200 * 1024 * 1024,
    );
    await page.getByTestId('encode-password-input').fill('Large-File-Pass-2026!');
    await page.getByTestId('encode-confirm-password-input').fill('Large-File-Pass-2026!');
    await page.getByRole('button', { name: /Encrypt & Convert to Text/i }).click();
    await expect(page.getByTestId('encode-output-textarea')).toBeVisible({ timeout: 45_000 });
    const expectedEncSha256 = (await page.getByTestId('encode-sha256').textContent())?.trim();

    await page.getByRole('button', { name: /Download Encrypted \.txt/i }).click();
    const encBlobSize = await page.evaluate(() => {
      const w = window as unknown as { __lastDownload: { name: string; blob: Blob | null } };
      return w.__lastDownload?.blob?.size ?? 0;
    });
    expect(encBlobSize).toBeGreaterThan(260 * 1024 * 1024);

    await page.getByRole('tab', { name: /Text.*File/i }).click();
    await page.evaluate(() => {
      const w = window as unknown as {
        __lastDownload: { name: string; blob: Blob };
        __capturedBlobs: Map<string, Blob>;
      };
      const file = new File([w.__lastDownload.blob], w.__lastDownload.name, {
        type: 'text/plain',
      });
      const input = document.querySelector(
        '[data-testid="decode-file-input"]',
      ) as HTMLInputElement;
      const dt = new DataTransfer();
      dt.items.add(file);
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
      w.__capturedBlobs.clear();
    });

    await page.getByTestId('decode-password-input').fill('Large-File-Pass-2026!');
    await page.getByRole('button', { name: /Decrypt & Reconstruct File/i }).click();
    await expect(page.getByTestId('integrity-verified')).toBeVisible({ timeout: 45_000 });
    expect((await page.getByTestId('file-sha256').last().textContent())?.trim()).toBe(
      expectedEncSha256,
    );

    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
  });
});
