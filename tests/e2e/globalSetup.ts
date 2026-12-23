import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIST_DIR = resolve(fileURLToPath(new URL('../../dist', import.meta.url)));
const HOST = '127.0.0.1';
const PORT = 4173;

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

export default async function globalSetup(): Promise<() => Promise<void>> {
  const server = createServer((req, res) => {
    const rawUrl = req.url ?? '/';
    const pathname = rawUrl.split('?')[0] ?? '/';
    let decodedPath: string;
    try {
      decodedPath = decodeURIComponent(pathname);
    } catch {
      res.writeHead(400);
      res.end('Bad Request');
      return;
    }

    const relative = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
    const candidate = resolve(DIST_DIR, relative);

    // Guard against path traversal outside dist/
    if (candidate !== DIST_DIR && !candidate.startsWith(DIST_DIR + sep)) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }

    let filePath = candidate;
    if (!existsSync(filePath) || !statSync(filePath).isFile()) {
      // SPA fallback for extensionless navigation routes
      if (!extname(relative)) {
        filePath = join(DIST_DIR, 'index.html');
      } else {
        res.writeHead(404);
        res.end('Not Found');
        return;
      }
    }

    const ext = extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
    const body = readFileSync(filePath);

    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': body.byteLength,
      'Cache-Control': 'no-cache',
    });
    res.end(body);
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(PORT, HOST, () => resolveListen());
  });

  return async () => {
    server.closeAllConnections?.();
    await new Promise<void>((resolveClose) => {
      server.close(() => resolveClose());
    });
  };
}
