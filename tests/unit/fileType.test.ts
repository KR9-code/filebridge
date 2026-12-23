import { describe, expect, it } from 'vitest';
import { encodeBase64 } from '../../src/core/base64';
import { detectFileType, detectFileTypeFromBase64Sample } from '../../src/core/fileType';

const enc = new TextEncoder();

describe('Magic-byte and content file type detection', () => {
  it('detects PDF, PNG, JPEG, GIF, WebP, WAV, BMP, and ICO signatures', () => {
    expect(detectFileType(enc.encode('%PDF-1.7\n...')).extension).toBe('.pdf');
    expect(
      detectFileType(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])).extension,
    ).toBe('.png');
    expect(detectFileType(new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10])).extension).toBe(
      '.jpg',
    );
    expect(detectFileType(enc.encode('GIF89a\x01\x00\x01\x00')).extension).toBe('.gif');
    expect(detectFileType(enc.encode('RIFF\x00\x00\x00\x00WEBP')).extension).toBe('.webp');
    expect(detectFileType(enc.encode('RIFF\x00\x00\x00\x00WAVE')).extension).toBe('.wav');

    const bmp = new Uint8Array(20);
    bmp[0] = 0x42;
    bmp[1] = 0x4d;
    // bytes 6..9 are 0x00
    expect(detectFileType(bmp).extension).toBe('.bmp');

    // Plain text starting with "BM" must NOT be misclassified as BMP
    expect(detectFileType(enc.encode('BMW cars are built in Munich.')).extension).toBe('.txt');

    expect(detectFileType(new Uint8Array([0x00, 0x00, 0x01, 0x00, 0x01, 0x00])).extension).toBe(
      '.ico',
    );
  });

  it('detects ZIP archives and Office containers (DOCX, XLSX, PPTX, EPUB)', () => {
    const zipHeader = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]);
    expect(detectFileType(zipHeader).extension).toBe('.zip');

    const docx = new Uint8Array(64);
    docx.set(zipHeader, 0);
    docx.set(enc.encode('word/document.xml'), 30);
    expect(detectFileType(docx).extension).toBe('.docx');

    const xlsx = new Uint8Array(64);
    xlsx.set(zipHeader, 0);
    xlsx.set(enc.encode('xl/workbook.xml'), 30);
    expect(detectFileType(xlsx).extension).toBe('.xlsx');

    const pptx = new Uint8Array(64);
    pptx.set(zipHeader, 0);
    pptx.set(enc.encode('ppt/presentation.xml'), 30);
    expect(detectFileType(pptx).extension).toBe('.pptx');
  });

  it('detects GZIP, 7z, MP4, MP3, WASM, and EXE while guarding plain text starting with MZ', () => {
    expect(detectFileType(new Uint8Array([0x1f, 0x8b, 0x08, 0x00])).extension).toBe('.gz');
    expect(
      detectFileType(new Uint8Array([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])).extension,
    ).toBe('.7z');
    expect(detectFileType(enc.encode('\x00\x00\x00\x18ftypisom')).extension).toBe('.mp4');
    expect(detectFileType(enc.encode('ID3\x04\x00\x00')).extension).toBe('.mp3');
    expect(detectFileType(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])).extension).toBe(
      '.wasm',
    );

    // Valid minimal PE header with 'PE\0\0' at e_lfanew = 0x40
    const pe = new Uint8Array(128);
    pe[0] = 0x4d;
    pe[1] = 0x5a;
    pe[0x3c] = 0x40;
    pe[0x40] = 0x50;
    pe[0x41] = 0x45;
    pe[0x42] = 0x00;
    pe[0x43] = 0x00;
    expect(detectFileType(pe).extension).toBe('.exe');

    // Plain text starting with "MZ" must stay .txt
    expect(
      detectFileType(
        enc.encode('MZ is a two-letter string at the start of this ordinary text note.'),
      ).extension,
    ).toBe('.txt');
  });

  it('detects JSON, HTML, SVG, XML, UTF-8 plain text (including Unicode), and unknown binary (.bin)', () => {
    expect(detectFileType(enc.encode('{"hello": "world", "count": 42}')).extension).toBe('.json');
    expect(detectFileType(enc.encode('<!DOCTYPE html><html><body>Hi</body></html>')).extension).toBe(
      '.html',
    );
    expect(detectFileType(enc.encode('<svg xmlns="http://www.w3.org/2000/svg"></svg>')).extension).toBe(
      '.svg',
    );
    expect(detectFileType(enc.encode('<?xml version="1.0"?><root/>')).extension).toBe('.xml');
    expect(detectFileType(enc.encode('Hello world! 日本語 العربية 🚀')).extension).toBe('.txt');

    const unknown = new Uint8Array([0x01, 0xfe, 0x00, 0x99, 0x80, 0xaa, 0xbb, 0xcc]);
    const res = detectFileType(unknown);
    expect(res.detected).toBe(false);
    expect(res.extension).toBe('.bin');

    // Binary tail overrides text-looking prefix
    expect(
      detectFileType(enc.encode('ASCII header'), {
        isPartialPrefix: true,
        fullDataHasBinaryBytes: true,
      }).extension,
    ).toBe('.bin');
  });

  it('detects file type directly from a Base64 sample string', () => {
    const pdfB64 = encodeBase64(enc.encode('%PDF-1.7\n1 0 obj<<>>endobj'));
    expect(detectFileTypeFromBase64Sample(pdfB64)?.extension).toBe('.pdf');

    const txtB64 = encodeBase64(enc.encode('Just a plain text transfer message.'));
    expect(detectFileTypeFromBase64Sample(txtB64)?.extension).toBe('.txt');

    const pngB64 = encodeBase64(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
    expect(detectFileTypeFromBase64Sample(pngB64)?.extension).toBe('.png');

    expect(detectFileTypeFromBase64Sample('!!!')).toBeNull();
  });
});
