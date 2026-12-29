import {
  createCipheriv,
  createDecipheriv,
  hkdfSync,
  randomBytes,
  scrypt,
} from "node:crypto";

const PREFIX = "SSHMCPKEY1.";
const WRAP_INFO = "ssh-mcp-server session key";
// 128 MiB and three passes for every guess. Part of the format: changing these needs a new prefix.
const SCRYPT = { N: 2 ** 17, r: 8, p: 3, maxmem: 256 * 1024 * 1024 };

// salt(16) | nonce(12) | tag(16) | ciphertext
function encrypt(key: Buffer, salt: Buffer, plaintext: Buffer): Buffer {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(salt);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([salt, nonce, cipher.getAuthTag(), ciphertext]);
}

function decrypt(key: Buffer, sealed: Buffer): Buffer | undefined {
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, sealed.subarray(16, 28));
    decipher.setAAD(sealed.subarray(0, 16));
    decipher.setAuthTag(sealed.subarray(28, 44));
    return Buffer.concat([decipher.update(sealed.subarray(44)), decipher.final()]);
  } catch {
    return undefined;
  }
}

/** Phones and keyboards differ in spacing and Unicode form, never in the words themselves. */
export function normalizePassphrase(passphrase: string): string {
  return passphrase.normalize("NFKC").trim().replace(/\s+/g, " ");
}

function passphraseKey(passphrase: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(normalizePassphrase(passphrase), salt, 32, SCRYPT, (error, key) =>
      error ? reject(error) : resolve(key));
  });
}

function decodeKey(encryptedKey: string): Buffer {
  const text = encryptedKey.trim();
  const sealed = Buffer.from(text.slice(PREFIX.length), "base64url");
  if (!text.startsWith(PREFIX) || sealed.length <= 44) {
    throw new Error("The encrypted private key is not in the format 'ssh-mcp-server keygen' prints");
  }
  return sealed;
}

export function assertEncryptedKey(encryptedKey: string): void {
  decodeKey(encryptedKey);
}

export async function encryptPrivateKey(privateKey: string, passphrase: string): Promise<string> {
  const salt = randomBytes(16);
  const sealed = encrypt(await passphraseKey(passphrase, salt), salt, Buffer.from(privateKey));
  return PREFIX + sealed.toString("base64url");
}

/** Undefined for a wrong passphrase. Nothing else on the server can check a guess. */
export async function decryptPrivateKey(encryptedKey: string, passphrase: string): Promise<Buffer | undefined> {
  const sealed = decodeKey(encryptedKey);
  return decrypt(await passphraseKey(passphrase, sealed.subarray(0, 16)), sealed);
}

// Codes and access tokens are 256 random bits, so a fast derivation is enough.
function tokenKey(token: string, salt: Buffer): Buffer {
  return Buffer.from(hkdfSync("sha256", token, salt, WRAP_INFO, 32));
}

export function wrapKey(privateKey: Buffer, token: string): Buffer {
  const salt = randomBytes(16);
  return encrypt(tokenKey(token, salt), salt, privateKey);
}

export function unwrapKey(wrapped: Buffer, token: string): Buffer | undefined {
  return decrypt(tokenKey(token, wrapped.subarray(0, 16)), wrapped);
}
