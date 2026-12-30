// Starts the HTTP transport, and refuses to without a strong token. See docker/README.md.
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function fail(message) {
  console.error(message);
  process.exit(1);
}

const env = process.env;
const loginMode = Boolean(env.SSH_MCP_ENCRYPTED_KEY?.trim());
if (env.SSH_MCP_ENCRYPTED_KEY && !loginMode) fail("SSH_MCP_ENCRYPTED_KEY is blank");
if (!loginMode && (env.SSH_MCP_HTTP_TOKEN ?? "").trim().length < 32) {
  fail("SSH_MCP_HTTP_TOKEN is missing or shorter than 32 characters");
}
if (loginMode && env.SSH_MCP_PRIVATE_KEY_BASE64) {
  fail("Remove SSH_MCP_PRIVATE_KEY_BASE64: with SSH_MCP_ENCRYPTED_KEY, that must be the only key");
}

let configFile = env.SSH_MCP_CONFIG_FILE ?? "/run/config/ssh.json";
if (env.SSH_MCP_CONFIG_JSON) {
  let config;
  try {
    config = JSON.parse(env.SSH_MCP_CONFIG_JSON);
  } catch {
    // The parser's own message can quote the input, so it is not logged.
    fail("SSH_MCP_CONFIG_JSON is not valid JSON");
  }
  const directory = mkdtempSync(join(tmpdir(), "ssh-mcp-"));
  if (env.SSH_MCP_PRIVATE_KEY_BASE64) {
    const keyFile = join(directory, "key");
    writeFileSync(keyFile, Buffer.from(env.SSH_MCP_PRIVATE_KEY_BASE64, "base64"), { mode: 0o600 });
    for (const connection of Object.values(config)) connection.privateKey ??= keyFile;
  }
  configFile = join(directory, "ssh.json");
  writeFileSync(configFile, JSON.stringify(config), { mode: 0o600 });
  delete env.SSH_MCP_CONFIG_JSON;
  delete env.SSH_MCP_PRIVATE_KEY_BASE64;
}

process.argv.push(
  "--mcp-transport", "http",
  "--http-host", "0.0.0.0",
  "--http-port", "3000",
  "--config-file", configFile,
);
if (env.SSH_MCP_PUBLIC_HOST) process.argv.push("--http-allowed-hosts", env.SSH_MCP_PUBLIC_HOST);
if (loginMode) {
  const options = {
    "--login-url": env.SSH_MCP_LOGIN_URL,
    "--login-client-id": env.SSH_MCP_LOGIN_CLIENT_ID,
    "--login-redirect-uris": env.SSH_MCP_LOGIN_REDIRECT_URIS,
    "--login-minutes": env.SSH_MCP_LOGIN_MINUTES,
    "--login-idle-minutes": env.SSH_MCP_LOGIN_IDLE_MINUTES,
  };
  // One argument each: a client ID may start with a dash.
  for (const [name, value] of Object.entries(options)) if (value) process.argv.push(`${name}=${value}`);
  if (env.SSH_MCP_LOGIN_MANUAL_TOKEN === "1") process.argv.push("--login-manual-token");
  if (env.SSH_MCP_TRUST_PROXY === "1") process.argv.push("--trust-proxy");
}
await import("./build/index.js");
