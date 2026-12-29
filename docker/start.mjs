// Starts the HTTP transport, and refuses to without a strong token. See docker/README.md.
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function fail(message) {
  console.error(message);
  process.exit(1);
}

const env = process.env;
if ((env.SSH_MCP_HTTP_TOKEN ?? "").trim().length < 32) {
  fail("SSH_MCP_HTTP_TOKEN is missing or shorter than 32 characters");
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
await import("./build/index.js");
