import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../../src/App';

describe('FileBridge UI integration & privacy guarantees', () => {
  const fetchSpy = vi.fn();
  const beaconSpy = vi.fn();
  let originalFetch: typeof globalThis.fetch;
  let originalBeacon: typeof navigator.sendBeacon | undefined;

  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    originalFetch = globalThis.fetch;
    globalThis.fetch = fetchSpy as unknown as typeof globalThis.fetch;
    originalBeacon = navigator.sendBeacon;
    Object.defineProperty(navigator, 'sendBeacon', {
      configurable: true,
      writable: true,
      value: beaconSpy,
    });
    fetchSpy.mockReset();
    beaconSpy.mockReset();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    Object.defineProperty(navigator, 'sendBeacon', {
      configurable: true,
      writable: true,
      value: originalBeacon,
    });
  });

  it('encodes and decodes a file in the UI with zero network requests and zero leaked storage', async () => {
    const user = userEvent.setup();
    render(<App />);

    // Select a binary PDF file
    const pdfBytes = new TextEncoder().encode('%PDF-1.4\nFileBridge integration test\n%%EOF');
    const file = new File([pdfBytes], 'secret-invoice.pdf', { type: 'application/pdf' });

    const fileInput = screen.getByTestId('encode-file-input');
    await user.upload(fileInput, file);

    expect(screen.getByTestId('file-info-card')).toHaveTextContent('secret-invoice.pdf');
    expect(screen.getByTestId('file-info-card')).toHaveTextContent('application/pdf');

    // Convert to Text (default FileBridge Package mode)
    await user.click(screen.getByRole('button', { name: /Convert to Text/i }));

    const outputArea = await screen.findByTestId('encode-output-textarea');
    const pkgText = (outputArea as HTMLTextAreaElement).value;
    expect(pkgText).toContain('FILEBRIDGE/1');
    expect(pkgText).toContain('-----BEGIN PAYLOAD-----');

    // Verify no file content or filename was written to browser storage
    expect(JSON.stringify(window.localStorage)).not.toContain('secret-invoice.pdf');
    expect(JSON.stringify(window.localStorage)).not.toContain('FILEBRIDGE/1');
    expect(JSON.stringify(window.sessionStorage)).toBe('{}');

    // Switch to Text -> File workspace
    await user.click(screen.getByRole('tab', { name: /Text.*File/i }));
    const decodeInput = screen.getByTestId('decode-input-textarea');
    await user.click(decodeInput);
    await user.paste(pkgText);

    expect(screen.getByTestId('detect-badge')).toHaveTextContent(/FileBridge Package v1/i);

    await user.click(screen.getByRole('button', { name: /^Decode$/i }));
    await waitFor(() => {
      expect(screen.getByTestId('integrity-verified')).toBeInTheDocument();
    });
    expect(screen.getByTestId('download-reconstructed-btn')).toBeEnabled();
    expect(screen.getByTestId('download-reconstructed-btn')).toHaveTextContent('secret-invoice.pdf');

    // Assert zero network traffic during the entire encode + decode flow
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(beaconSpy).not.toHaveBeenCalled();
  });

  it('prompts for XOR key, never persists it, and blocks download on wrong key', async () => {
    const user = userEvent.setup();
    render(<App />);

    const file = new File([new Uint8Array([1, 2, 3, 4, 255, 0, 128])], 'xor-sample.bin', {
      type: 'application/octet-stream',
    });
    await user.upload(screen.getByTestId('encode-file-input'), file);

    // Enable XOR + Base64
    await user.click(screen.getByRole('button', { name: /Advanced Settings/i }));
    await user.click(screen.getByRole('checkbox', { name: /Enable XOR \+ Base64 mode/i }));
    await user.type(screen.getByLabelText(/XOR Key \(UTF-8\)/i), 'TopSecretXorKey!');

    await user.click(screen.getByRole('button', { name: /Convert to Text/i }));
    const outputArea = await screen.findByTestId('encode-output-textarea');
    const pkgText = (outputArea as HTMLTextAreaElement).value;
    expect(pkgText).not.toContain('TopSecretXorKey!');

    // Verify key never leaked into storage
    expect(JSON.stringify(window.localStorage)).not.toContain('TopSecretXorKey!');
    expect(JSON.stringify(window.sessionStorage)).not.toContain('TopSecretXorKey!');

    // Switch to decode workspace
    await user.click(screen.getByRole('tab', { name: /Text.*File/i }));
    const decodeInput = screen.getByTestId('decode-input-textarea');
    await user.click(decodeInput);
    await user.paste(pkgText);

    // XOR key prompt should appear automatically
    const xorInput = screen.getByTestId('decode-xor-key-input');
    await user.type(xorInput, 'WrongKey');
    await user.click(screen.getByRole('button', { name: /^Decode$/i }));

    await waitFor(() => {
      expect(screen.getByTestId('integrity-failed')).toBeInTheDocument();
    });
    expect(screen.getByTestId('download-reconstructed-btn')).toBeDisabled();

    // Retry with the right key
    await user.clear(xorInput);
    await user.type(xorInput, 'TopSecretXorKey!');
    await user.click(screen.getByRole('button', { name: /^Decode$/i }));

    await waitFor(() => {
      expect(screen.getByTestId('integrity-verified')).toBeInTheDocument();
    });
    expect(screen.getByTestId('download-reconstructed-btn')).toBeEnabled();
  });

  it('supports raw Base64 decode with a manually provided filename', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('tab', { name: /Text.*File/i }));
    const input = screen.getByTestId('decode-input-textarea');
    await user.click(input);
    await user.paste('JVBERi0xLjQK');

    const filenameInput = screen.getByTestId('manual-filename-input');
    await user.clear(filenameInput);
    await user.type(filenameInput, 'document.pdf');

    await user.click(screen.getByRole('button', { name: /^Decode$/i }));

    await waitFor(() => {
      expect(screen.getByTestId('integrity-unverified')).toBeInTheDocument();
    });
    expect(screen.getByTestId('download-reconstructed-btn')).toHaveTextContent('document.pdf');
  });

  it('encrypts and decrypts a password-protected FILEBRIDGE/ENC/1 package with zero leaks', async () => {
    const user = userEvent.setup();
    render(<App />);

    const secretBytes = new TextEncoder().encode('%PDF-1.7\nEncrypted Integration Test\n%%EOF');
    const file = new File([secretBytes], 'private-tax-return.pdf', { type: 'application/pdf' });
    await user.upload(screen.getByTestId('encode-file-input'), file);

    // Switch to Encrypted Package transfer mode
    await user.click(screen.getByRole('radio', { name: /Encrypted Package/i }));
    expect(screen.getByTestId('password-protection-panel')).toBeInTheDocument();
    expect(
      screen.getByText(/If you lose this password, FileBridge cannot recover your file\./i),
    ).toBeInTheDocument();

    // Select low-memory Argon2id in Advanced Settings for fast test execution
    await user.click(screen.getByRole('button', { name: /Advanced Settings/i }));
    await user.selectOptions(screen.getByTestId('kdf-profile-select'), 'argon2id-low-memory');

    // Verify mismatch password validation
    const pwInput = screen.getByTestId('encode-password-input');
    const confirmInput = screen.getByTestId('encode-confirm-password-input');
    await user.type(pwInput, 'MyStrongPassphrase-2026!');
    await user.type(confirmInput, 'DifferentPassphrase');
    expect(screen.getByText(/Passwords do not match\./i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Encrypt & Convert to Text/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/do not match/i);

    // Fix confirmation and encrypt
    await user.clear(confirmInput);
    await user.type(confirmInput, 'MyStrongPassphrase-2026!');
    await user.click(screen.getByRole('button', { name: /Encrypt & Convert to Text/i }));

    const outputArea = await screen.findByTestId('encode-output-textarea');
    const encText = (outputArea as HTMLTextAreaElement).value;
    expect(encText).toContain('FILEBRIDGE/ENC/1');
    expect(encText).not.toContain('private-tax-return.pdf');
    expect(encText).not.toContain('MyStrongPassphrase-2026!');

    // Assert zero storage leaks
    expect(JSON.stringify(window.localStorage)).not.toContain('private-tax-return.pdf');
    expect(JSON.stringify(window.localStorage)).not.toContain('MyStrongPassphrase-2026!');
    expect(JSON.stringify(window.sessionStorage)).toBe('{}');

    // Switch to decode workspace and paste encrypted text
    await user.click(screen.getByRole('tab', { name: /Text.*File/i }));
    const decodeInput = screen.getByTestId('decode-input-textarea');
    await user.click(decodeInput);
    await user.paste(encText);

    expect(screen.getByTestId('detect-badge')).toHaveTextContent(/Encrypted FileBridge Package/i);
    expect(screen.getByTestId('encrypted-envelope-card')).toBeInTheDocument();
    expect(screen.getByTestId('encrypted-envelope-card')).not.toHaveTextContent(
      'private-tax-return.pdf',
    );

    // Wrong password must fail and never show a download button
    const decodePw = screen.getByTestId('decode-password-input');
    await user.type(decodePw, 'Wrong-Password!');
    await user.click(screen.getByRole('button', { name: /Decrypt & Reconstruct File/i }));
    await waitFor(() => {
      expect(screen.getByTestId('decode-error')).toHaveTextContent(/incorrect password/i);
    });
    expect(screen.queryByTestId('download-reconstructed-btn')).not.toBeInTheDocument();

    // Correct password succeeds and restores original filename & integrity verified badge
    await user.clear(decodePw);
    await user.type(decodePw, 'MyStrongPassphrase-2026!');
    await user.click(screen.getByRole('button', { name: /Decrypt & Reconstruct File/i }));
    await waitFor(() => {
      expect(screen.getByTestId('integrity-verified')).toBeInTheDocument();
    });
    expect(screen.getByTestId('download-reconstructed-btn')).toHaveTextContent(
      'private-tax-return.pdf',
    );

    // Zero network requests during encryption + decryption
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(beaconSpy).not.toHaveBeenCalled();
  });

  it('packs and encrypts a nested folder, hides paths, and previews contents after decryption', async () => {
    const user = userEvent.setup();
    render(<App />);

    const f1 = new File([new TextEncoder().encode('Hello from nested folder!')], 'readme.txt', {
      type: 'text/plain',
    });
    Object.defineProperty(f1, 'webkitRelativePath', {
      value: 'MyProject/docs/readme.txt',
      configurable: true,
    });
    const f2 = new File([new Uint8Array([0x50, 0x4b, 0x00, 0xff, 0x42])], 'data.bin', {
      type: 'application/octet-stream',
    });
    Object.defineProperty(f2, 'webkitRelativePath', {
      value: 'MyProject/assets/data.bin',
      configurable: true,
    });

    const folderInput = screen.getByTestId('encode-folder-input');
    await user.upload(folderInput, [f1, f2]);

    expect(screen.getByTestId('file-info-card')).toHaveTextContent('MyProject.zip');
    expect(screen.getByTestId('folder-preview-list')).toHaveTextContent('MyProject/docs/readme.txt');
    expect(screen.getByTestId('folder-preview-list')).toHaveTextContent('MyProject/assets/data.bin');

    // Encrypt folder as FILEBRIDGE/ENC/1
    await user.click(screen.getByRole('radio', { name: /Encrypted Package/i }));
    await user.click(screen.getByRole('button', { name: /Advanced Settings/i }));
    await user.selectOptions(screen.getByTestId('kdf-profile-select'), 'argon2id-low-memory');

    await user.type(screen.getByTestId('encode-password-input'), 'FolderSecret-2026!');
    await user.type(screen.getByTestId('encode-confirm-password-input'), 'FolderSecret-2026!');
    await user.click(screen.getByRole('button', { name: /Encrypt Folder to Text/i }));

    const outputArea = await screen.findByTestId('encode-output-textarea');
    const encText = (outputArea as HTMLTextAreaElement).value;
    expect(encText).toContain('FILEBRIDGE/ENC/1');
    expect(encText).not.toContain('MyProject');
    expect(encText).not.toContain('readme.txt');
    expect(encText).not.toContain('data.bin');

    // Switch to decode workspace and decrypt
    await user.click(screen.getByRole('tab', { name: /Text.*File/i }));
    const decodeInput = screen.getByTestId('decode-input-textarea');
    await user.click(decodeInput);
    await user.paste(encText);

    await user.type(screen.getByTestId('decode-password-input'), 'FolderSecret-2026!');
    await user.click(screen.getByRole('button', { name: /Decrypt & Reconstruct File/i }));

    await waitFor(() => {
      expect(screen.getByTestId('integrity-verified')).toBeInTheDocument();
    });

    const folderContents = await screen.findByTestId('decoded-folder-contents');
    expect(folderContents).toHaveTextContent('MyProject/docs/readme.txt');
    expect(folderContents).toHaveTextContent('MyProject/assets/data.bin');
    expect(screen.getByTestId('download-reconstructed-btn')).toHaveTextContent('MyProject.zip');

    // Zero network requests during entire folder encryption + decryption flow
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(beaconSpy).not.toHaveBeenCalled();
  });
});
