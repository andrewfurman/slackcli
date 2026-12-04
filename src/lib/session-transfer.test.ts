import { describe, expect, test } from 'bun:test';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import type { BrowserAuthConfig, StandardAuthConfig, WorkspacesData } from '../types/index.ts';
import { InvalidInputError, NotFoundError } from './cli-errors.ts';
import { FileSecretStore, loadCredentials, metadataOf, type SecretStore } from './secret-store.ts';
import {
  AUTH_BUNDLE_FORMAT,
  AUTH_BUNDLE_VERSION,
  exportAuthBundle,
  importAuthBundle,
  parseAuthBundle,
  readBundleInput,
  writeExportFile,
} from './session-transfer.ts';
import { AmbiguousWorkspaceError, putWorkspace } from './workspaces.ts';

const STANDARD_CONFIG: StandardAuthConfig = {
  workspace_id: 'T0123456789',
  workspace_name: 'Acme',
  user_id: 'U0123456789',
  auth_type: 'standard',
  token: 'xoxb-example-standard-token-value',
  token_type: 'bot',
};

const BROWSER_CONFIG: BrowserAuthConfig = {
  workspace_id: 'T0987654321',
  workspace_name: 'Contoso',
  workspace_url: 'https://contoso.slack.com',
  user_id: 'U0987654321',
  auth_type: 'browser',
  xoxd_token: 'xoxd-example-cookie-value',
  xoxc_token: 'xoxc-example-token-value',
  dbd_cookie: 'dbd-example-cookie',
  dbd_download_scope: 'files',
  user_agent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/141.0.0.0',
};

async function makeSeededStore(): Promise<{ data: WorkspacesData; store: FileSecretStore }> {
  const data: WorkspacesData = { workspaces: {} };
  const store = new FileSecretStore(data);
  await putWorkspace(data, store, STANDARD_CONFIG, 'acme-bot');
  await putWorkspace(data, store, BROWSER_CONFIG);
  data.default_workspace = 'T0987654321';
  return { data, store };
}

describe('exportAuthBundle', () => {
  test('exports all profiles with credentials and strips host-local storage fields', async () => {
    const { data, store } = await makeSeededStore();
    // Simulate host-local storage markers that should not leak into portable bundles.
    data.workspaces['acme-bot']!.secret_backend = 'keychain';
    data.workspaces['acme-bot']!.secret_cleanup_pending = 'file';

    const fixedNow = new Date('2026-12-04T12:00:00.000Z');
    const bundle = await exportAuthBundle(data, store, undefined, fixedNow);

    expect(bundle.format).toBe(AUTH_BUNDLE_FORMAT);
    expect(bundle.version).toBe(AUTH_BUNDLE_VERSION);
    expect(bundle.exported_at).toBe('2026-12-04T12:00:00.000Z');
    expect(bundle.default_profile).toBe('T0987654321');
    expect(bundle.profiles).toHaveLength(2);

    const std = bundle.profiles.find((p) => p.profile === 'acme-bot')!;
    expect(std.config.auth_type).toBe('standard');
    expect(std.config.secret_backend).toBeUndefined();
    expect(std.config.secret_cleanup_pending).toBeUndefined();
    if (std.config.auth_type === 'standard') {
      expect(std.config.token).toBe(STANDARD_CONFIG.token);
    }

    const br = bundle.profiles.find((p) => p.profile === 'T0987654321')!;
    expect(br.config.auth_type).toBe('browser');
    if (br.config.auth_type === 'browser') {
      expect(br.config.xoxc_token).toBe(BROWSER_CONFIG.xoxc_token);
      expect(br.config.xoxd_token).toBe(BROWSER_CONFIG.xoxd_token);
      expect(br.config.user_agent).toBe(BROWSER_CONFIG.user_agent);
      expect(br.config.dbd_cookie).toBe(BROWSER_CONFIG.dbd_cookie);
      expect(br.config.dbd_download_scope).toBe('files');
    }
  });

  test('exports a single profile selected by profile name or workspace name', async () => {
    const { data, store } = await makeSeededStore();
    const bundle = await exportAuthBundle(data, store, 'acme-bot');
    expect(bundle.profiles).toHaveLength(1);
    expect(bundle.profiles[0]!.profile).toBe('acme-bot');
    expect(bundle.default_profile).toBeUndefined();
  });

  test('throws NotFoundError when no workspaces exist or selector does not match', async () => {
    const empty: WorkspacesData = { workspaces: {} };
    const emptyStore = new FileSecretStore(empty);
    await expect(exportAuthBundle(empty, emptyStore)).rejects.toThrow(NotFoundError);

    const { data, store } = await makeSeededStore();
    await expect(exportAuthBundle(data, store, 'nonexistent')).rejects.toThrow(NotFoundError);
  });
});

describe('parseAuthBundle & importAuthBundle', () => {
  test('round-trips multi-profile bundle and preserves default_profile on empty target', async () => {
    const { data: srcData, store: srcStore } = await makeSeededStore();
    const bundle = await exportAuthBundle(srcData, srcStore);
    const parsed = parseAuthBundle(JSON.stringify(bundle));

    const dstData: WorkspacesData = { workspaces: {} };
    const dstStore = new FileSecretStore(dstData);
    const summary = await importAuthBundle(dstData, dstStore, parsed);

    expect(summary).toHaveLength(2);
    expect(dstData.default_workspace).toBe('T0987654321');
    expect(Object.keys(dstData.workspaces).sort()).toEqual(['T0987654321', 'acme-bot']);

    const restoredBrowser = await loadCredentials(
      dstStore,
      'T0987654321',
      metadataOf(dstData.workspaces['T0987654321']!),
    );
    expect(restoredBrowser.auth_type).toBe('browser');
    if (restoredBrowser.auth_type === 'browser') {
      expect(restoredBrowser.xoxc_token).toBe(BROWSER_CONFIG.xoxc_token);
      expect(restoredBrowser.xoxd_token).toBe(BROWSER_CONFIG.xoxd_token);
      expect(restoredBrowser.user_agent).toBe(BROWSER_CONFIG.user_agent);
    }
  });

  test('does not overwrite existing default_workspace on non-empty target', async () => {
    const { data: srcData, store: srcStore } = await makeSeededStore();
    const bundle = await exportAuthBundle(srcData, srcStore, 'acme-bot');

    const dstData: WorkspacesData = { workspaces: {} };
    const dstStore = new FileSecretStore(dstData);
    await putWorkspace(dstData, dstStore, BROWSER_CONFIG);
    expect(dstData.default_workspace).toBe('T0987654321');

    await importAuthBundle(dstData, dstStore, parseAuthBundle(JSON.stringify(bundle)));
    expect(dstData.default_workspace).toBe('T0987654321');
  });

  test('accepts a raw workspaces.json document directly', async () => {
    const { data: srcData } = await makeSeededStore();
    const parsed = parseAuthBundle(JSON.stringify(srcData));
    expect(parsed.default_profile).toBe('T0987654321');
    expect(parsed.profiles).toHaveLength(2);
  });

  test('filters profiles on import and detects ambiguous selectors', async () => {
    const data: WorkspacesData = { workspaces: {} };
    const store = new FileSecretStore(data);
    await putWorkspace(data, store, STANDARD_CONFIG, 'acme-bot');
    await putWorkspace(
      data,
      store,
      { ...STANDARD_CONFIG, user_id: 'U9999999999', token_type: 'user' },
      'acme-user',
    );
    const raw = JSON.stringify(await exportAuthBundle(data, store));

    expect(() => parseAuthBundle(raw, 'T0123456789')).toThrow(AmbiguousWorkspaceError);
    const single = parseAuthBundle(raw, 'acme-user');
    expect(single.profiles).toHaveLength(1);
    expect(single.profiles[0]!.profile).toBe('acme-user');
  });

  test('refuses to overwrite an existing profile belonging to a different workspace', async () => {
    const dstData: WorkspacesData = { workspaces: {} };
    const dstStore = new FileSecretStore(dstData);
    await putWorkspace(dstData, dstStore, BROWSER_CONFIG, 'shared-name');

    const conflicting = parseAuthBundle(
      JSON.stringify({
        format: AUTH_BUNDLE_FORMAT,
        version: AUTH_BUNDLE_VERSION,
        exported_at: '2026-12-04T12:00:00.000Z',
        profiles: [{ profile: 'shared-name', config: STANDARD_CONFIG }],
      }),
    );

    await expect(importAuthBundle(dstData, dstStore, conflicting)).rejects.toThrow(
      InvalidInputError,
    );
  });

  test('redacts quoted token fragments on invalid JSON and rejects bad bundles', () => {
    expect(() => parseAuthBundle('{ "token": "xoxb-super-secret-value" broken }')).toThrow(
      InvalidInputError,
    );
    try {
      parseAuthBundle('{ "token": "xoxb-super-secret-value" broken }');
    } catch (err) {
      expect((err as Error).message).not.toContain('xoxb-super-secret-value');
    }

    // Unsupported version
    expect(() =>
      parseAuthBundle(
        JSON.stringify({ format: AUTH_BUNDLE_FORMAT, version: 99, profiles: [] }),
      ),
    ).toThrow(InvalidInputError);

    // Prototype pollution key
    expect(() =>
      parseAuthBundle(
        JSON.stringify({
          format: AUTH_BUNDLE_FORMAT,
          version: 1,
          profiles: [{ profile: '__proto__', config: STANDARD_CONFIG }],
        }),
      ),
    ).toThrow(InvalidInputError);

    // Invalid workspace_url on browser auth
    expect(() =>
      parseAuthBundle(
        JSON.stringify({
          format: AUTH_BUNDLE_FORMAT,
          version: 1,
          profiles: [
            {
              profile: 'bad-browser',
              config: { ...BROWSER_CONFIG, workspace_url: 'http://evil.example.com' },
            },
          ],
        }),
      ),
    ).toThrow(InvalidInputError);

    // Duplicate profile keys
    expect(() =>
      parseAuthBundle(
        JSON.stringify({
          format: AUTH_BUNDLE_FORMAT,
          version: 1,
          profiles: [
            { profile: 'dup', config: STANDARD_CONFIG },
            { profile: 'dup', config: STANDARD_CONFIG },
          ],
        }),
      ),
    ).toThrow(InvalidInputError);
  });

  test('writeExportFile writes with mode 0600 inside a shared temp directory', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'slackcli-export-test-'));
    try {
      const { data, store } = await makeSeededStore();
      const bundle = await exportAuthBundle(data, store);
      const outFile = join(dir, 'nested', 'bundle.json');
      await writeExportFile(outFile, bundle);

      if (process.platform !== 'win32') {
        const info = await stat(outFile);
        expect(info.mode & 0o777).toBe(0o600);
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  test('works across an external (Keychain-like) SecretStore for export and import', async () => {
    const map = new Map<string, string>();
    const externalStore: SecretStore = {
      backend: 'keychain',
      async get(key) {
        return map.get(key) ?? null;
      },
      async set(key, value) {
        map.set(key, value);
      },
      async delete(key) {
        map.delete(key);
      },
    };

    const srcData: WorkspacesData = { workspaces: {} };
    await putWorkspace(srcData, externalStore, STANDARD_CONFIG, 'acme-bot', 'keychain');
    // Confirm the document holds metadata only (no inline token)
    expect((srcData.workspaces['acme-bot'] as unknown as Record<string, unknown>).token).toBeUndefined();

    const bundle = await exportAuthBundle(srcData, externalStore);
    expect(bundle.profiles).toHaveLength(1);
    const exportedCfg = bundle.profiles[0]!.config;
    expect(exportedCfg.secret_backend).toBeUndefined();
    expect(exportedCfg.auth_type === 'standard' && exportedCfg.token).toBe(STANDARD_CONFIG.token);

    const dstMap = new Map<string, string>();
    const dstExternal: SecretStore = {
      backend: 'keychain',
      async get(key) {
        return dstMap.get(key) ?? null;
      },
      async set(key, value) {
        dstMap.set(key, value);
      },
      async delete(key) {
        dstMap.delete(key);
      },
    };
    const dstData: WorkspacesData = { workspaces: {} };
    await importAuthBundle(dstData, dstExternal, parseAuthBundle(JSON.stringify(bundle)), 'keychain');
    expect(dstData.workspaces['acme-bot']?.secret_backend).toBe('keychain');
    expect(dstMap.size).toBe(1);
  });

  test('multi-profile import is atomic when profile 2 conflicts or store.set fails', async () => {
    const dstData: WorkspacesData = { workspaces: {} };
    const dstStore = new FileSecretStore(dstData);
    await putWorkspace(dstData, dstStore, BROWSER_CONFIG, 'shared-name');

    // Profile 1 is valid, profile 2 conflicts with existing 'shared-name'
    const conflictingBundle = parseAuthBundle(
      JSON.stringify({
        format: AUTH_BUNDLE_FORMAT,
        version: AUTH_BUNDLE_VERSION,
        exported_at: '2026-12-04T12:00:00.000Z',
        profiles: [
          { profile: 'brand-new', config: STANDARD_CONFIG },
          { profile: 'shared-name', config: STANDARD_CONFIG },
        ],
      }),
    );

    await expect(importAuthBundle(dstData, dstStore, conflictingBundle)).rejects.toThrow(
      InvalidInputError,
    );
    // Profile 1 must NOT have been applied!
    expect(Object.keys(dstData.workspaces)).toEqual(['shared-name']);

    // Mid-loop store failure rolls back profile 1's newly written external credentials
    const kv = new Map<string, string>();
    let setCalls = 0;
    const flakyStore: SecretStore = {
      backend: 'keychain',
      async get(key) {
        return kv.get(key) ?? null;
      },
      async set(key, value) {
        setCalls++;
        if (setCalls === 2) throw new Error('simulated keychain failure');
        kv.set(key, value);
      },
      async delete(key) {
        kv.delete(key);
      },
    };
    const freshData: WorkspacesData = { workspaces: {} };
    const twoProfiles = parseAuthBundle(
      JSON.stringify({
        format: AUTH_BUNDLE_FORMAT,
        version: AUTH_BUNDLE_VERSION,
        exported_at: '2026-12-04T12:00:00.000Z',
        profiles: [
          { profile: 'p1', config: STANDARD_CONFIG },
          { profile: 'p2', config: BROWSER_CONFIG },
        ],
      }),
    );
    await expect(importAuthBundle(freshData, flakyStore, twoProfiles, 'keychain')).rejects.toThrow(
      'simulated keychain failure',
    );
    expect(Object.keys(freshData.workspaces)).toEqual([]);
    expect(kv.size).toBe(0);
  });

  test('canonicalizes workspace_url, validates user_agent/dbd_cookie, and splits scoped raw dbd_cookie', async () => {
    const rawWithScopedDbd = JSON.stringify({
      default_workspace: 'T0987654321',
      workspaces: {
        T0987654321: {
          ...BROWSER_CONFIG,
          workspace_url: 'https://CONTOSO.SLACK.COM/',
          dbd_cookie: 'files dbd-example-cookie',
          dbd_download_scope: undefined,
        },
      },
    });
    const parsed = parseAuthBundle(rawWithScopedDbd);
    const cfg = parsed.profiles[0]!.config;
    expect(cfg.auth_type).toBe('browser');
    if (cfg.auth_type === 'browser') {
      expect(cfg.workspace_url).toBe('https://contoso.slack.com');
      expect(cfg.dbd_cookie).toBe('dbd-example-cookie');
      expect(cfg.dbd_download_scope).toBe('files');
    }

    // Invalid user_agent (control char)
    expect(() =>
      parseAuthBundle(
        JSON.stringify({
          format: AUTH_BUNDLE_FORMAT,
          version: 1,
          profiles: [{ profile: 'p', config: { ...BROWSER_CONFIG, user_agent: 'bad\r\nheader' } }],
        }),
      ),
    ).toThrow(InvalidInputError);

    // Invalid dbd_cookie (contains semicolon)
    expect(() =>
      parseAuthBundle(
        JSON.stringify({
          format: AUTH_BUNDLE_FORMAT,
          version: 1,
          profiles: [{ profile: 'p', config: { ...BROWSER_CONFIG, dbd_cookie: 'bad;cookie' } }],
        }),
      ),
    ).toThrow(InvalidInputError);

    // Object.prototype keys like toString rejected
    expect(() =>
      parseAuthBundle(
        JSON.stringify({
          format: AUTH_BUNDLE_FORMAT,
          version: 1,
          profiles: [{ profile: 'toString', config: STANDARD_CONFIG }],
        }),
      ),
    ).toThrow(InvalidInputError);
  });

  test('readBundleInput rejects TTY stdin, empty input, and oversized files', async () => {
    await expect(
      readBundleInput('-', { stdinIsTTY: () => true }),
    ).rejects.toThrow(InvalidInputError);

    await expect(
      readBundleInput('-', {
        stdinIsTTY: () => false,
        stdin: Readable.from(['   ']),
      }),
    ).rejects.toThrow(InvalidInputError);

    await expect(
      readBundleInput('/tmp/huge.json', {
        statFile: async () => ({ size: 10_000_000 }),
        limits: { maxBytes: 1024, timeoutMs: 1000 },
      }),
    ).rejects.toThrow(InvalidInputError);
  });
});
