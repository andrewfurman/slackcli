import { exists, mkdir, readFile, stat } from 'node:fs/promises';
import { dirname } from 'node:path';
import { isatty } from 'node:tty';
import { getLogger } from '@logtape/logtape';
import type {
  BrowserAuthConfig,
  DbdDownloadScope,
  SecretBackend,
  StandardAuthConfig,
  TokenType,
  WorkspaceConfig,
  WorkspacesData,
} from '../types/index.ts';
import { slackWorkspaceOrigin } from './browser-auth.ts';
import { InvalidInputError, NotFoundError } from './cli-errors.ts';
import { isDbdCookieValue } from './curl-parser.ts';
import {
  MAX_STDIN_BYTES,
  readStreamText,
  STDIN_PATH,
  STDIN_TIMEOUT_MS,
  type StreamLimits,
  type TextSource,
} from './message-input.ts';
import {
  deleteCredentials,
  loadCredentials,
  metadataOf,
  RoutingSecretStore,
  type SecretStore,
} from './secret-store.ts';
import { sanitizeUserAgent } from './user-agent.ts';
import {
  AmbiguousWorkspaceError,
  deriveStorageKey,
  describeLoadError,
  loadWorkspaces,
  putWorkspace,
  resolveWorkspace,
  saveWorkspaces,
  writePrivateFile,
} from './workspaces.ts';

const logger = getLogger(['slackcli', 'session-transfer']);

export const AUTH_BUNDLE_FORMAT = 'slackcli-auth-bundle';
export const AUTH_BUNDLE_VERSION = 1;
export const MAX_BUNDLE_BYTES = MAX_STDIN_BYTES;

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const VALID_TOKEN_TYPES = new Set<TokenType>(['bot', 'user']);
const VALID_DBD_SCOPES = new Set<DbdDownloadScope>(['api', 'workspace', 'files']);
const SCOPED_DBD_RE = /^(api|workspace|files) (.+)$/;

export interface ExportedProfileEntry {
  profile: string;
  config: WorkspaceConfig;
}

export interface AuthExportBundle {
  format: typeof AUTH_BUNDLE_FORMAT;
  version: typeof AUTH_BUNDLE_VERSION;
  exported_at: string;
  default_profile?: string;
  profiles: ExportedProfileEntry[];
}

export interface ParsedImportBundle {
  default_profile?: string;
  profiles: ExportedProfileEntry[];
}

export interface ImportedProfileSummary {
  profile: string;
  workspace_id: string;
  workspace_name: string;
  auth_type: WorkspaceConfig['auth_type'];
}

export interface BundleInputDeps {
  stdin?: TextSource;
  stdinIsTTY?: () => boolean;
  readFile?: (path: string) => Promise<string>;
  statFile?: (path: string) => Promise<{ size: number }>;
  limits?: StreamLimits;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nonEmptyString(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function isSafeProfileKey(key: string): boolean {
  return !FORBIDDEN_KEYS.has(key) && !Object.hasOwn(Object.prototype, key);
}

// Strip host-local credential storage fields before exporting so a bundle
// exported on macOS Keychain imports cleanly on Linux (and vice versa).
function sanitizeForExport(config: WorkspaceConfig): WorkspaceConfig {
  const { secret_backend: _sb, secret_cleanup_pending: _scp, ...rest } = config;
  return rest as WorkspaceConfig;
}

function parseDbdFields(
  rawDbd: unknown,
  rawScope: unknown,
  label: string,
): { dbd_cookie?: string; dbd_download_scope?: DbdDownloadScope } {
  let dbdScope: DbdDownloadScope | undefined;
  if (rawScope !== undefined) {
    if (typeof rawScope !== 'string' || !VALID_DBD_SCOPES.has(rawScope as DbdDownloadScope)) {
      throw new InvalidInputError(`Profile "${label}" has an invalid dbd_download_scope.`);
    }
    dbdScope = rawScope as DbdDownloadScope;
  }

  if (rawDbd === undefined) {
    return dbdScope ? { dbd_download_scope: dbdScope } : {};
  }

  if (typeof rawDbd !== 'string') {
    throw new InvalidInputError(`Profile "${label}" has an invalid dbd_cookie.`);
  }

  // Raw workspaces.json stores scoped dbd cookies as "<scope> <cookie>".
  // Split that prefix when dbd_download_scope is not separately provided so
  // re-storing never double-prefixes it.
  let dbdCookie = rawDbd;
  if (dbdScope === undefined) {
    const match = SCOPED_DBD_RE.exec(rawDbd);
    if (match) {
      dbdScope = match[1] as DbdDownloadScope;
      dbdCookie = match[2]!;
    }
  }

  if (!isDbdCookieValue(dbdCookie)) {
    throw new InvalidInputError(`Profile "${label}" has an invalid dbd_cookie.`);
  }

  return {
    dbd_cookie: dbdCookie,
    ...(dbdScope ? { dbd_download_scope: dbdScope } : {}),
  };
}

function validateWorkspaceConfig(raw: unknown, label: string): WorkspaceConfig {
  if (!isPlainObject(raw)) {
    throw new InvalidInputError(`Profile "${label}" must be a JSON object.`);
  }

  const workspaceId = nonEmptyString(raw.workspace_id);
  const workspaceName = nonEmptyString(raw.workspace_name);
  if (!workspaceId || !workspaceName) {
    throw new InvalidInputError(
      `Profile "${label}" is missing required workspace_id or workspace_name.`,
    );
  }
  if (!isSafeProfileKey(workspaceId)) {
    throw new InvalidInputError(`Profile "${label}" has an invalid workspace_id.`);
  }

  const profile = raw.profile === undefined ? undefined : nonEmptyString(raw.profile) ?? undefined;
  if (raw.profile !== undefined && (!profile || !isSafeProfileKey(profile))) {
    throw new InvalidInputError(`Profile "${label}" has an invalid profile name.`);
  }
  const userId = raw.user_id === undefined ? undefined : nonEmptyString(raw.user_id) ?? undefined;

  if (raw.auth_type === 'standard') {
    const token = nonEmptyString(raw.token);
    const tokenType = raw.token_type as TokenType;
    if (!token) {
      throw new InvalidInputError(`Profile "${label}" (standard auth) is missing a token.`);
    }
    if (!VALID_TOKEN_TYPES.has(tokenType)) {
      throw new InvalidInputError(
        `Profile "${label}" (standard auth) must have token_type "bot" or "user".`,
      );
    }
    const cfg: StandardAuthConfig = {
      workspace_id: workspaceId,
      workspace_name: workspaceName,
      auth_type: 'standard',
      token,
      token_type: tokenType,
      ...(profile ? { profile } : {}),
      ...(userId ? { user_id: userId } : {}),
    };
    return cfg;
  }

  if (raw.auth_type === 'browser') {
    const rawUrl = nonEmptyString(raw.workspace_url);
    const canonicalOrigin = rawUrl ? slackWorkspaceOrigin(rawUrl) : null;
    if (!canonicalOrigin) {
      throw new InvalidInputError(
        `Profile "${label}" (browser auth) must have a valid https://*.slack.com workspace_url.`,
      );
    }
    const xoxdToken = nonEmptyString(raw.xoxd_token);
    const xoxcToken = nonEmptyString(raw.xoxc_token);
    if (!xoxdToken || !xoxcToken) {
      throw new InvalidInputError(
        `Profile "${label}" (browser auth) is missing xoxd_token or xoxc_token.`,
      );
    }

    const dbdFields = parseDbdFields(raw.dbd_cookie, raw.dbd_download_scope, label);

    let userAgent: string | undefined;
    if (raw.user_agent !== undefined) {
      const sanitized = sanitizeUserAgent(raw.user_agent);
      if (!sanitized) {
        throw new InvalidInputError(`Profile "${label}" has an invalid user_agent.`);
      }
      userAgent = sanitized;
    }

    const cfg: BrowserAuthConfig = {
      workspace_id: workspaceId,
      workspace_name: workspaceName,
      workspace_url: canonicalOrigin,
      auth_type: 'browser',
      xoxd_token: xoxdToken,
      xoxc_token: xoxcToken,
      ...(profile ? { profile } : {}),
      ...(userId ? { user_id: userId } : {}),
      ...dbdFields,
      ...(userAgent ? { user_agent: userAgent } : {}),
    };
    return cfg;
  }

  throw new InvalidInputError(
    `Profile "${label}" has unsupported auth_type (expected "standard" or "browser").`,
  );
}

// Read a bundle from a file path or "-" (stdin) with TTY, size, and timeout guards.
export async function readBundleInput(
  filePath: string,
  deps: BundleInputDeps = {},
): Promise<string> {
  const trimmed = filePath.trim();
  if (!trimmed) {
    throw new InvalidInputError('--file path must not be empty.');
  }

  if (trimmed === STDIN_PATH) {
    const isTty = deps.stdinIsTTY ? deps.stdinIsTTY() : isatty(0);
    if (isTty) {
      throw new InvalidInputError(
        'Cannot read from stdin on an interactive terminal; pipe a bundle or redirect a file.',
        'slackcli auth import --file - < slack-auth.json',
      );
    }
    const source = deps.stdin ?? process.stdin;
    const limits: StreamLimits = deps.limits ?? {
      maxBytes: MAX_BUNDLE_BYTES,
      timeoutMs: STDIN_TIMEOUT_MS,
    };
    let text: string;
    try {
      text = await readStreamText(source, limits);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new InvalidInputError(`Could not read bundle from stdin: ${detail}`);
    }
    if (!text.trim()) {
      throw new InvalidInputError('Auth bundle input on stdin is empty.');
    }
    return text;
  }

  const statFn = deps.statFile ?? ((p: string) => stat(p));
  const readFn = deps.readFile ?? ((p: string) => readFile(p, 'utf-8'));
  const maxBytes = deps.limits?.maxBytes ?? MAX_BUNDLE_BYTES;

  let info: { size: number };
  try {
    info = await statFn(trimmed);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new InvalidInputError(`Could not read "${trimmed}": ${detail}`);
  }
  if (info.size > maxBytes) {
    throw new InvalidInputError(
      `Bundle file "${trimmed}" exceeds the ${maxBytes}-byte size limit.`,
    );
  }

  let text: string;
  try {
    text = await readFn(trimmed);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new InvalidInputError(`Could not read "${trimmed}": ${detail}`);
  }
  if (!text.trim()) {
    throw new InvalidInputError(`Bundle file "${trimmed}" is empty.`);
  }
  return text;
}

// Export one or all profiles from a loaded workspaces document + secret store.
// Pure over (data, store) so it is unit-testable across both file and keychain stores.
export async function exportAuthBundle(
  data: WorkspacesData,
  store: SecretStore,
  workspaceSelector?: string,
  now: Date = new Date(),
): Promise<AuthExportBundle> {
  let keys: string[];
  if (workspaceSelector) {
    const resolved = resolveWorkspace(data, workspaceSelector);
    if (!resolved) {
      throw new NotFoundError(`Workspace "${workspaceSelector}" not found.`);
    }
    keys = [resolved.key];
  } else {
    keys = Object.keys(data.workspaces);
    if (keys.length === 0) {
      throw new NotFoundError('No stored workspaces to export.');
    }
  }

  const profiles: ExportedProfileEntry[] = [];
  for (const key of keys) {
    const record = data.workspaces[key];
    if (!record) continue;
    const full = await loadCredentials(store, key, metadataOf(record));
    profiles.push({
      profile: key,
      config: sanitizeForExport(full),
    });
  }

  const defaultProfile =
    data.default_workspace && keys.includes(data.default_workspace)
      ? data.default_workspace
      : undefined;

  logger.info('Exported {count} auth profile(s)', {
    count: profiles.length,
    profiles: profiles.map((p) => p.profile),
  });

  return {
    format: AUTH_BUNDLE_FORMAT,
    version: AUTH_BUNDLE_VERSION,
    exported_at: now.toISOString(),
    ...(defaultProfile ? { default_profile: defaultProfile } : {}),
    profiles,
  };
}

// Parse and validate a portable auth bundle JSON (or a raw workspaces.json file).
// Never echoes raw token content in error messages.
export function parseAuthBundle(
  rawText: string,
  workspaceFilter?: string,
): ParsedImportBundle {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new InvalidInputError(
      `Input is not valid JSON (expected output from "slackcli auth export"): ${describeLoadError(err)}`,
    );
  }

  if (!isPlainObject(parsed)) {
    throw new InvalidInputError('Expected a JSON object from "slackcli auth export".');
  }

  const rawEntries: Array<{ key: string; rawConfig: unknown }> = [];
  let defaultProfile: string | undefined;

  const isBundle = parsed.format === AUTH_BUNDLE_FORMAT || Array.isArray(parsed.profiles);
  if (isBundle) {
    if (parsed.format !== undefined && parsed.format !== AUTH_BUNDLE_FORMAT) {
      throw new InvalidInputError(`Unsupported bundle format "${String(parsed.format)}".`);
    }
    if (parsed.version !== undefined && parsed.version !== AUTH_BUNDLE_VERSION) {
      throw new InvalidInputError(
        `Unsupported bundle version ${String(parsed.version)} (expected ${AUTH_BUNDLE_VERSION}).`,
      );
    }
    if (!Array.isArray(parsed.profiles)) {
      throw new InvalidInputError('Auth bundle is missing a "profiles" array.');
    }
    if (typeof parsed.default_profile === 'string' && parsed.default_profile.trim().length > 0) {
      defaultProfile = parsed.default_profile.trim();
    }
    for (let i = 0; i < parsed.profiles.length; i++) {
      const item = parsed.profiles[i];
      if (!isPlainObject(item)) {
        throw new InvalidInputError(`Bundle entry at index ${i} must be a JSON object.`);
      }
      const key = nonEmptyString(item.profile);
      if (!key || !isSafeProfileKey(key)) {
        throw new InvalidInputError(`Bundle entry at index ${i} has an invalid profile name.`);
      }
      rawEntries.push({ key, rawConfig: item.config });
    }
  } else if (isPlainObject(parsed.workspaces)) {
    // Also accept a raw workspaces.json document directly.
    if (typeof parsed.default_workspace === 'string' && parsed.default_workspace.trim().length > 0) {
      defaultProfile = parsed.default_workspace.trim();
    }
    for (const [rawKey, rawConfig] of Object.entries(parsed.workspaces)) {
      const key = nonEmptyString(rawKey);
      if (!key || !isSafeProfileKey(key)) {
        throw new InvalidInputError(`Invalid workspace key "${rawKey}" in input.`);
      }
      rawEntries.push({ key, rawConfig });
    }
  } else {
    throw new InvalidInputError(
      'Unrecognized JSON structure: expected a "slackcli auth export" bundle or workspaces.json.',
    );
  }

  if (rawEntries.length === 0) {
    throw new InvalidInputError('Auth bundle contains no profiles.');
  }

  const validated: ExportedProfileEntry[] = [];
  const seenKeys = new Set<string>();
  for (const { key, rawConfig } of rawEntries) {
    if (seenKeys.has(key)) {
      throw new InvalidInputError(`Duplicate profile "${key}" in auth bundle.`);
    }
    seenKeys.add(key);
    validated.push({
      profile: key,
      config: validateWorkspaceConfig(rawConfig, key),
    });
  }

  if (workspaceFilter) {
    const filtered = filterEntries(validated, workspaceFilter);
    return {
      default_profile: defaultProfile && filtered.some((p) => p.profile === defaultProfile)
        ? defaultProfile
        : undefined,
      profiles: filtered,
    };
  }

  return {
    ...(defaultProfile ? { default_profile: defaultProfile } : {}),
    profiles: validated,
  };
}

function filterEntries(
  entries: ExportedProfileEntry[],
  selector: string,
): ExportedProfileEntry[] {
  const byProfile = entries.filter((e) => e.profile === selector || e.config.profile === selector);
  if (byProfile.length === 1) return byProfile;
  if (byProfile.length > 1) {
    throw new AmbiguousWorkspaceError(selector, byProfile.map((e) => e.profile));
  }

  const byId = entries.filter((e) => e.config.workspace_id === selector);
  if (byId.length === 1) return byId;
  if (byId.length > 1) {
    throw new AmbiguousWorkspaceError(selector, byId.map((e) => e.profile));
  }

  const byName = entries.filter((e) => e.config.workspace_name === selector);
  if (byName.length === 1) return byName;
  if (byName.length > 1) {
    throw new AmbiguousWorkspaceError(selector, byName.map((e) => e.profile));
  }

  throw new NotFoundError(`Workspace "${selector}" not found in auth bundle.`);
}

// Import parsed profiles into a loaded workspaces document + secret store.
// Pre-validates every entry against a staged copy before mutating `data` or
// `store`, and rolls back in-memory mutations + newly written credentials if a
// mid-loop store write fails.
export async function importAuthBundle(
  data: WorkspacesData,
  store: SecretStore,
  bundle: ParsedImportBundle,
  secretBackend: SecretBackend = 'file',
): Promise<ImportedProfileSummary[]> {
  // Phase 1: pre-validate every profile key against a staged copy so a
  // conflict on profile N never leaves profiles 1..N-1 half-applied.
  const staged: WorkspacesData = {
    default_workspace: data.default_workspace,
    workspaces: { ...data.workspaces },
  };
  for (const entry of bundle.profiles) {
    const explicitProfile =
      entry.profile === entry.config.workspace_id ? undefined : entry.profile;
    const key = deriveStorageKey(staged, entry.config, explicitProfile);
    staged.workspaces[key] = entry.config;
  }

  // Phase 2: apply writes with rollback on failure.
  const previousDefault = data.default_workspace;
  const previousWorkspaces = { ...data.workspaces };
  const newlyCreated: Array<{ key: string; authType: WorkspaceConfig['auth_type'] }> = [];
  const imported: ImportedProfileSummary[] = [];

  try {
    for (const entry of bundle.profiles) {
      const explicitProfile =
        entry.profile === entry.config.workspace_id ? undefined : entry.profile;
      const targetKey = deriveStorageKey(data, entry.config, explicitProfile);
      const existed = Object.hasOwn(previousWorkspaces, targetKey);
      const storedKey = await putWorkspace(
        data,
        store,
        entry.config,
        explicitProfile,
        secretBackend,
      );
      if (!existed) {
        newlyCreated.push({ key: storedKey, authType: entry.config.auth_type });
      }
      imported.push({
        profile: storedKey,
        workspace_id: entry.config.workspace_id,
        workspace_name: entry.config.workspace_name,
        auth_type: entry.config.auth_type,
      });
    }
  } catch (err) {
    // Best-effort rollback of any newly created secret-store entries and full
    // restoration of the in-memory WorkspacesData document.
    for (const created of newlyCreated) {
      await deleteCredentials(store, created.key, created.authType).catch(() => {});
    }
    data.workspaces = previousWorkspaces;
    data.default_workspace = previousDefault;
    throw err;
  }

  // If the target machine had no default workspace yet, preserve the bundle's
  // default_profile when it was part of the imported set.
  if (!previousDefault && bundle.default_profile) {
    const matched = imported.find((p) => p.profile === bundle.default_profile);
    if (matched) {
      data.default_workspace = matched.profile;
    }
  }

  logger.info('Imported {count} auth profile(s)', {
    count: imported.length,
    profiles: imported.map((p) => p.profile),
  });

  return imported;
}

// Thin IO wrappers that wire loadWorkspaces/saveWorkspaces + RoutingSecretStore.
export async function exportStoredAuth(workspaceSelector?: string): Promise<AuthExportBundle> {
  const data = await loadWorkspaces();
  const store = new RoutingSecretStore(data);
  return exportAuthBundle(data, store, workspaceSelector);
}

export async function writeExportFile(outputPath: string, bundle: AuthExportBundle): Promise<void> {
  const dir = dirname(outputPath);
  if (dir && dir !== '.' && !(await exists(dir))) {
    await mkdir(dir, { recursive: true, mode: 0o700 });
  }
  await writePrivateFile(outputPath, `${JSON.stringify(bundle, null, 2)}\n`);
}

export async function importStoredAuth(
  rawText: string,
  options: { workspaceFilter?: string; secretBackend?: SecretBackend } = {},
): Promise<ImportedProfileSummary[]> {
  const bundle = parseAuthBundle(rawText, options.workspaceFilter);
  const data = await loadWorkspaces();
  const store = new RoutingSecretStore(data);
  const imported = await importAuthBundle(data, store, bundle, options.secretBackend ?? 'file');
  await saveWorkspaces(data);
  return imported;
}
