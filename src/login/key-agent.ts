import type { ParsedKey } from "ssh2";
import { ToolError } from "../utils/tool-error.js";
import { signedInRequest } from "./session.js";

/**
 * Signs in to a host with the key of the current signed-in request. ssh2 keeps a privateKey
 * option for as long as the connection is open; an agent can forget the key after authentication.
 */
export function createKeyAgent(ssh2: typeof import("ssh2")) {
  const privateKey = signedInRequest.getStore()?.readKey();
  if (!privateKey) throw new ToolError("SSH_AUTHENTICATION_MISSING", "Not signed in, or the server was locked");
  const parsed = ssh2.utils.parseKey(privateKey);
  privateKey.fill(0);
  if (parsed instanceof Error) {
    throw new ToolError("SSH_AUTHENTICATION_MISSING", "The decrypted private key is not usable");
  }
  const parsedKey: ParsedKey = Array.isArray(parsed) ? parsed[0] : parsed;
  const publicKey = `${parsedKey.type} ${parsedKey.getPublicSSH().toString("base64")}`;
  return new (keyAgentClass(ssh2))(parsedKey, publicKey);
}

function keyAgentClass(ssh2: typeof import("ssh2")) {
  return class KeyAgent extends ssh2.BaseAgent<string> {
    private key?: ParsedKey;

    constructor(key: ParsedKey, private readonly publicKey: string) {
      super();
      this.key = key;
    }

    getIdentities(callback: (error?: Error | null, keys?: string[]) => void): void {
      callback(null, [this.publicKey]);
    }

    sign(_publicKey: unknown, data: Buffer, options: unknown, callback?: unknown): void {
      const done = (typeof options === "function" ? options : callback) as (error?: Error | null, signature?: Buffer) => void;
      const hash = typeof options === "object" ? (options as { hash?: string } | null)?.hash : undefined;
      if (!this.key) return done(new Error("The key is no longer available"));
      const signature = this.key.sign(data, hash) as Buffer | Error;
      if (signature instanceof Error) done(signature);
      else done(null, signature);
    }

    forget(): void {
      this.key = undefined;
    }
  };
}
