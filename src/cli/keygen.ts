import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { createInterface } from "node:readline/promises";
import { Writable } from "node:stream";
import { encryptPrivateKey, normalizePassphrase } from "../login/crypto.js";

const require = createRequire(import.meta.url);

export async function generateLoginKey(passphrase: string) {
  if (!normalizePassphrase(passphrase)) throw new Error("The passphrase is empty");
  const { utils } = require("ssh2") as typeof import("ssh2");
  const pair = utils.generateKeyPairSync("ed25519", { comment: "ssh-mcp-server" });
  return {
    encryptedKey: await encryptPrivateKey(pair.private, passphrase),
    publicKey: pair.public,
    clientId: randomBytes(24).toString("hex"),
  };
}

export async function runKeygen(args: string[]): Promise<void> {
  if (args.length > 0) throw new Error("keygen takes no arguments. It asks for the passphrase, which keeps it out of your shell history");
  if (!process.stdin.isTTY) throw new Error("keygen asks for the passphrase, so it needs a terminal");
  const prompts = createInterface({
    input: process.stdin,
    output: new Writable({ write: (_chunk, _encoding, done) => done() }),
    terminal: true,
  });
  const ask = async (question: string) => {
    process.stderr.write(question);
    const answer = await prompts.question("");
    process.stderr.write("\n");
    return answer;
  };
  try {
    console.error("Choose a strong passphrase. Someone who steals the encrypted key can guess it offline, as often as they like.");
    const passphrase = await ask("Passphrase (not shown): ");
    if (normalizePassphrase(await ask("Again: ")) !== normalizePassphrase(passphrase)) throw new Error("The passphrases differ");
    const { encryptedKey, publicKey, clientId } = await generateLoginKey(passphrase);
    console.log(`Encrypted private key (SSH_MCP_ENCRYPTED_KEY):\n${encryptedKey}\n\n` +
      `Public key (authorized_keys on the host):\n${publicKey}\n\n` +
      `Client ID (--login-client-id, and in the app that connects):\n${clientId}`);
  } finally {
    prompts.close();
  }
}
