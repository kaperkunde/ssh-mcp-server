import type { ParsedKey } from "ssh2";
import { ToolError } from "../utils/tool-error.js";
import { signedInRequest } from "./session.js";

/**
 * Signs in to a host with the key of the current signed-in request. ssh2 keeps a privateKey
 * option for as long as the connection is open; an agent can forget the key after authentication.
 */
export function createKeyAgent(ssh2: typeof import("ssh2")) {
  const privateKey = signedInRequest.getStore()?.privateKey;
  if (!privateKey) throw new ToolError("SSH_AUTHENTICATION_MISSING", "Not signed in, or the server was locked");
  const parsed = ssh2.utils.parseKey(privateKey);
  if (parsed instanceof Error) {
    throw new ToolError("SSH_AUTHENTICATION_MISSING", "The decrypted private key is not usable");
  }
  let key: ParsedKey | undefined = Array.isArray(parsed) ? parsed[0] : parsed;
  const publicKey = `${key.type} ${key.getPublicSSH().toString("base64")}`;

  class KeyAgent extends ssh2.BaseAgent<string> {
    getIdentities(callback: (error?: Error | null, keys?: string[]) => void): void {
      callback(null, [publicKey]);
    }

    sign(_publicKey: unknown, data: Buffer, options: unknown, callback?: unknown): void {
      const done = (typeof options === "function" ? options : callback) as (error?: Error | null, signature?: Buffer) => void;
      const hash = typeof options === "object" ? (options as { hash?: string } | null)?.hash : undefined;
      if (!key) return done(new Error("The key is no longer available"));
      const signature = key.sign(data, hash) as Buffer | Error;
      if (signature instanceof Error) done(signature);
      else done(null, signature);
    }

    forget(): void {
      key = undefined;
    }
  }
  return new KeyAgent();
}
