import { existsSync } from 'node:fs';
import { defineConfig } from '@playwright/test';

const systemChromePath = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const hasSystemChrome = existsSync(systemChromePath);

export default defineConfig({
  testDir: './tests/e2e',
  reporter: 'list',
  globalSetup: './tests/e2e/globalSetup.ts',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60_000,
  expect: {
    timeout: 15_000,
  },
  use: {
    baseURL: 'http://127.0.0.1:4173',
    headless: true,
    acceptDownloads: true,
    serviceWorkers: 'allow',
    launchOptions: hasSystemChrome
      ? { executablePath: systemChromePath }
      : { channel: 'chrome' },
  },
});
