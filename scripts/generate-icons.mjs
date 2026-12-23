import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';

const __dirname = dirname(fileURLToPath(import.meta.url));
const outDir = join(__dirname, '..', 'public', 'icons');
mkdirSync(outDir, { recursive: true });

// Precompute CRC32 table for PNG chunk integrity
const crcTable = new Uint32Array(256);
for (let n = 0; n < 256; n += 1) {
  let c = n;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  crcTable[n] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = crcTable[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0; // filter type None
    rgba.copy(raw, rowStart + 1, y * stride, (y + 1) * stride);
  }

  const compressed = deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    makeChunk('IHDR', ihdr),
    makeChunk('IDAT', compressed),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
}

function blendPixel(buf, width, height, x, y, r, g, b, alpha) {
  const ix = Math.floor(x);
  const iy = Math.floor(y);
  if (ix < 0 || iy < 0 || ix >= width || iy >= height || alpha <= 0) return;
  const a = Math.min(1, alpha);
  const idx = (iy * width + ix) * 4;
  const dstA = buf[idx + 3] / 255;
  const outA = a + dstA * (1 - a);
  if (outA <= 0) return;
  buf[idx] = Math.round((r * a + buf[idx] * dstA * (1 - a)) / outA);
  buf[idx + 1] = Math.round((g * a + buf[idx + 1] * dstA * (1 - a)) / outA);
  buf[idx + 2] = Math.round((b * a + buf[idx + 2] * dstA * (1 - a)) / outA);
  buf[idx + 3] = Math.round(outA * 255);
}

function distToSegment(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const lenSq = dx * dx + dy * dy;
  if (lenSq === 0) return Math.hypot(px - x1, py - y1);
  const t = Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / lenSq));
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

function signedRoundedRect(px, py, size, radius) {
  const cx = size / 2;
  const cy = size / 2;
  const hx = size / 2 - radius;
  const hy = size / 2 - radius;
  const dx = Math.max(Math.abs(px - cx) - hx, 0);
  const dy = Math.max(Math.abs(py - cy) - hy, 0);
  return Math.hypot(dx, dy) - radius;
}

function renderIcon(size, maskable) {
  const buf = Buffer.alloc(size * size * 4);
  const scale = maskable ? 0.72 : 1.0;
  const margin = ((1 - scale) * size) / 2;

  const toCanvas = (v) => margin + (v / 64) * (size * scale);

  // Sample arch polyline points in 64x64 coordinate space
  const archPts = [];
  const steps = 40;
  for (let i = 0; i <= steps; i += 1) {
    const t = i / steps;
    const x = 14 + (50 - 14) * t;
    const y = 34 - Math.sin(t * Math.PI) * 14;
    archPts.push([toCanvas(x), toCanvas(y)]);
  }

  const p1 = [toCanvas(14), toCanvas(42)];
  const p2 = [toCanvas(50), toCanvas(22)];
  const borderWidth = Math.max(1, size * 0.025);
  const strokeHalf = (size * scale * 4.2) / 64 / 2;
  const barHalf = (size * scale * 3.0) / 64 / 2;
  const dotR = (size * scale * 4.4) / 64;
  const cornerR = maskable ? 0 : size * 0.21;

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const px = x + 0.5;
      const py = y + 0.5;
      const idx = (y * size + x) * 4;

      // Rounded rect background clip
      const rrDist = maskable ? -10 : signedRoundedRect(px, py, size, cornerR);
      if (rrDist > 1) continue;

      const bgAlpha = maskable ? 1 : Math.max(0, Math.min(1, 0.5 - rrDist));
      // Subtle top-to-bottom slate gradient
      const gradT = y / size;
      const bgR = Math.round(11 + gradT * 5);
      const bgG = Math.round(14 + gradT * 7);
      const bgB = Math.round(20 + gradT * 12);
      blendPixel(buf, size, size, x, y, bgR, bgG, bgB, bgAlpha);

      // Subtle inner border for non-maskable icons
      if (!maskable && Math.abs(rrDist + borderWidth * 0.6) < borderWidth * 0.55) {
        blendPixel(buf, size, size, x, y, 45, 212, 191, 0.22 * bgAlpha);
      }

      // Left pillar (teal)
      const dLeft = distToSegment(px, py, toCanvas(14), toCanvas(42), toCanvas(14), toCanvas(21));
      const dLeftTop = distToSegment(px, py, toCanvas(14), toCanvas(21), toCanvas(24), toCanvas(21));
      const dTeal = Math.min(dLeft, dLeftTop);
      if (dTeal < strokeHalf + 1) {
        const a = Math.max(0, Math.min(1, strokeHalf + 0.5 - dTeal));
        blendPixel(buf, size, size, x, y, 45, 212, 191, a);
      }

      // Right pillar (sky)
      const dRight = distToSegment(px, py, toCanvas(50), toCanvas(22), toCanvas(50), toCanvas(43));
      const dRightBot = distToSegment(px, py, toCanvas(50), toCanvas(43), toCanvas(40), toCanvas(43));
      const dSky = Math.min(dRight, dRightBot);
      if (dSky < strokeHalf + 1) {
        const a = Math.max(0, Math.min(1, strokeHalf + 0.5 - dSky));
        blendPixel(buf, size, size, x, y, 56, 189, 248, a);
      }

      // Bridge arch gradient (teal -> sky)
      let minArch = Infinity;
      let archT = 0;
      for (let i = 0; i < archPts.length - 1; i += 1) {
        const d = distToSegment(px, py, archPts[i][0], archPts[i][1], archPts[i + 1][0], archPts[i + 1][1]);
        if (d < minArch) {
          minArch = d;
          archT = i / (archPts.length - 1);
        }
      }
      if (minArch < strokeHalf + 1) {
        const a = Math.max(0, Math.min(1, strokeHalf + 0.5 - minArch));
        const r = Math.round(45 + (56 - 45) * archT);
        const g = Math.round(212 + (189 - 212) * archT);
        const b = Math.round(191 + (248 - 191) * archT);
        blendPixel(buf, size, size, x, y, r, g, b, a);
      }

      // Text data bars under bridge
      const dBar1 = distToSegment(px, py, toCanvas(26), toCanvas(37), toCanvas(38), toCanvas(37));
      const dBar2 = distToSegment(px, py, toCanvas(26), toCanvas(43), toCanvas(34), toCanvas(43));
      const dBars = Math.min(dBar1, dBar2);
      if (dBars < barHalf + 1) {
        const a = Math.max(0, Math.min(1, barHalf + 0.5 - dBars));
        blendPixel(buf, size, size, x, y, 226, 232, 240, a);
      }

      // Terminal dots
      const dDot1 = Math.hypot(px - p1[0], py - p1[1]);
      if (dDot1 < dotR + 1) {
        const a = Math.max(0, Math.min(1, dotR + 0.5 - dDot1));
        blendPixel(buf, size, size, x, y, 45, 212, 191, a);
      }
      const dDot2 = Math.hypot(px - p2[0], py - p2[1]);
      if (dDot2 < dotR + 1) {
        const a = Math.max(0, Math.min(1, dotR + 0.5 - dDot2));
        blendPixel(buf, size, size, x, y, 56, 189, 248, a);
      }

      if (buf[idx + 3] === 0) {
        buf[idx] = 0;
        buf[idx + 1] = 0;
        buf[idx + 2] = 0;
      }
    }
  }

  return encodePng(size, size, buf);
}

writeFileSync(join(outDir, 'icon-192.png'), renderIcon(192, false));
writeFileSync(join(outDir, 'icon-512.png'), renderIcon(512, false));
writeFileSync(join(outDir, 'icon-maskable-512.png'), renderIcon(512, true));
console.log('Generated FileBridge icons in', outDir);
