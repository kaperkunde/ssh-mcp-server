import fs from "node:fs";
import type { SshConnectionConfigMap } from "../models/types.js";
import { assertEncryptedKey } from "./crypto.js";

const CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback";

/** Settings of login mode, where the SSH key is only readable after someone signs in. */
export interface LoginConfig {
  encryptedKey: string;
  publicUrl: string;
  clientId: string;
  redirectUris: string[];
  lifetimeMs: number;
  idleMs: number;
  trustProxy: boolean;
  manualToken: boolean;
}

export const LOGIN_OPTIONS = {
  "encrypted-key-file": { type: "string" },
  "login-url": { type: "string" },
  "login-client-id": { type: "string" },
  "login-redirect-uris": { type: "string" },
  "login-minutes": { type: "string" },
  "login-idle-minutes": { type: "string" },
  "trust-proxy": { type: "boolean" },
  "login-manual-token": { type: "boolean" },
} as const;

type LoginValues = { [name in keyof typeof LOGIN_OPTIONS]?: string | boolean };

function minutes(value: unknown, fallback: number, name: string): number {
  const parsed = value === undefined ? fallback : Number(value);
  if (!(parsed > 0 && parsed <= 24 * 60)) throw new Error(`--${name} must be more than 0 and at most 1440`);
  return parsed * 60_000;
}

function isSafeUrl(value: string): boolean {
  if (!URL.canParse(value)) return false;
  const { protocol, hostname, hash } = new URL(value);
  return !hash && (protocol === "https:" || (protocol === "http:" && ["localhost", "127.0.0.1"].includes(hostname)));
}

/**
 * Reads login mode's options. Undefined when it is off. Refuses to start next to any credential
 * that would work without signing in.
 */
export function parseLogin(
  values: LoginValues,
  configs: SshConnectionConfigMap,
  server: { transport: string; token?: string; preConnect: boolean },
): LoginConfig | undefined {
  const file = values["encrypted-key-file"];
  const configured = file ? fs.readFileSync(String(file), "utf8") : process.env.SSH_MCP_ENCRYPTED_KEY ?? "";
  const encryptedKey = configured.trim();
  if (!encryptedKey) {
    // A blank value was meant to turn login mode on. Going on without it could leave the server open.
    if (file || configured || values["login-url"] || values["login-client-id"] || values["login-manual-token"]) {
      throw new Error("Login mode needs an encrypted private key");
    }
    return undefined;
  }
  assertEncryptedKey(encryptedKey);
  if (server.transport !== "http") throw new Error("An encrypted private key needs --mcp-transport http");
  if (server.token) throw new Error("Remove the HTTP token: with an encrypted private key, clients sign in instead");
  if (server.preConnect) throw new Error("--pre-connect cannot work before someone signs in");
  for (const [name, config] of Object.entries(configs)) {
    if (config.privateKey || config.password || config.passphrase || config.agent || config.tryKeyboard || config.forwardAgent) {
      throw new Error(`Connection '${name}' has its own credential. With an encrypted private key, that key must be the only one`);
    }
    if (config.sudo) {
      throw new Error(`Connection '${name}' uses a sudo password, which is readable without signing in. Use a passwordless sudo rule`);
    }
    config.keyFromLogin = true;
  }

  const publicUrl = String(values["login-url"] ?? "");
  if (!isSafeUrl(publicUrl) || new URL(publicUrl).pathname !== "/") {
    throw new Error("--login-url must be this server's public https address, without a path");
  }
  // A stranger who does not know the client ID never gets to see the passphrase form.
  const clientId = String(values["login-client-id"] ?? "");
  if (!/^[A-Za-z0-9_-]{20,}$/.test(clientId)) {
    throw new Error("--login-client-id must be at least 20 letters, digits, - or _. 'ssh-mcp-server keygen' prints a random one");
  }
  const redirectUris = String(values["login-redirect-uris"] ?? CLAUDE_CALLBACK).split(",").map((uri) => uri.trim());
  if (!redirectUris.every(isSafeUrl)) throw new Error("--login-redirect-uris must be https addresses");
  return {
    encryptedKey,
    publicUrl,
    clientId,
    redirectUris,
    lifetimeMs: minutes(values["login-minutes"], 60, "login-minutes"),
    idleMs: minutes(values["login-idle-minutes"], 15, "login-idle-minutes"),
    trustProxy: values["trust-proxy"] === true,
    manualToken: values["login-manual-token"] === true,
  };
}
