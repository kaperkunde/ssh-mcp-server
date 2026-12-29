import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { Logger } from "../utils/logger.js";
import { unwrapKey, wrapKey } from "./crypto.js";

const CODE_LIFETIME_MS = 60_000;

/** What one signed-in request may use. The key is wiped when the request ends or the server locks. */
export interface SignedInRequest {
  clientIp: string;
  privateKey?: Buffer;
  lock: () => void;
}

/** Set only while a signed-in request runs, and only in login mode. */
export const signedInRequest = new AsyncLocalStorage<SignedInRequest>();

interface Session {
  tokenHash: Buffer;
  wrappedKey: Buffer;
  expiresAt: number;
  idleAt: number;
}

interface Grant {
  codeHash: Buffer;
  challenge: string;
  redirectUri: string;
  wrappedKey: Buffer;
  timer: NodeJS.Timeout;
}

function sha256(value: string): Buffer {
  return createHash("sha256").update(value).digest();
}

function randomToken(): string {
  return randomBytes(32).toString("base64url");
}

function wipe(request: SignedInRequest): void {
  request.privateKey?.fill(0);
  request.privateKey = undefined;
}

/**
 * Holds the private key of the one signed-in session, encrypted under its access token.
 * A new sign-in replaces the session before it.
 */
export class LoginSession {
  private grant?: Grant;
  private session?: Session;
  private timer?: NodeJS.Timeout;
  private readonly active = new Set<SignedInRequest>();

  constructor(
    private readonly lifetimeMs: number,
    private readonly idleMs: number,
    /** Closes every SSH connection. */
    private readonly onLock: () => void,
  ) {}

  /** Trades the decrypted key for a single-use authorization code. */
  createCode(privateKey: Buffer, challenge: string, redirectUri: string): string {
    this.dropGrant();
    const code = randomToken();
    const timer = setTimeout(() => this.dropGrant(), CODE_LIFETIME_MS);
    timer.unref();
    this.grant = { codeHash: sha256(code), challenge, redirectUri, wrappedKey: wrapKey(privateKey, code), timer };
    privateKey.fill(0);
    return code;
  }

  redeemCode(code: string, verifier: string, redirectUri?: string): { accessToken: string; expiresIn: number } | undefined {
    const grant = this.grant;
    if (!grant || !timingSafeEqual(sha256(code), grant.codeHash)) return undefined;
    this.dropGrant();
    if (sha256(verifier).toString("base64url") !== grant.challenge) return undefined;
    if (redirectUri !== undefined && redirectUri !== grant.redirectUri) return undefined;
    const privateKey = unwrapKey(grant.wrappedKey, code);
    if (!privateKey) return undefined;

    this.lock("a new sign-in");
    const accessToken = randomToken();
    const now = Date.now();
    this.session = {
      tokenHash: sha256(accessToken),
      wrappedKey: wrapKey(privateKey, accessToken),
      expiresAt: now + this.lifetimeMs,
      idleAt: now + this.idleMs,
    };
    privateKey.fill(0);
    this.arm();
    return { accessToken, expiresIn: Math.floor(this.lifetimeMs / 1000) };
  }

  /** Undefined when the token is not the current session's. */
  open(token: string, clientIp: string): SignedInRequest | undefined {
    this.check();
    const session = this.session;
    if (!session || !timingSafeEqual(sha256(token), session.tokenHash)) return undefined;
    const privateKey = unwrapKey(session.wrappedKey, token);
    return privateKey && { clientIp, privateKey, lock: () => this.lock("the lock tool") };
  }

  async run<T>(request: SignedInRequest, work: () => Promise<T>): Promise<T> {
    const session = this.session;
    this.active.add(request);
    try {
      return await signedInRequest.run(request, work);
    } finally {
      this.active.delete(request);
      wipe(request);
      if (session && session === this.session) {
        session.idleAt = Date.now() + this.idleMs;
        this.arm();
      }
    }
  }

  lock(reason: string): void {
    clearTimeout(this.timer);
    if (!this.session) return;
    this.session = undefined;
    for (const request of this.active) wipe(request);
    this.onLock();
    Logger.log(`AUDIT ${JSON.stringify({ event: "locked", reason })}`);
  }

  private dropGrant(): void {
    clearTimeout(this.grant?.timer);
    this.grant = undefined;
  }

  // A running request keeps the session from going idle, never from expiring.
  private check(): void {
    if (!this.session) return;
    const now = Date.now();
    if (now >= this.session.expiresAt) this.lock("the session expired");
    else if (this.active.size === 0 && now >= this.session.idleAt) this.lock("no use");
  }

  private arm(): void {
    clearTimeout(this.timer);
    if (!this.session) return;
    const { expiresAt, idleAt } = this.session;
    const next = this.active.size > 0 ? expiresAt : Math.min(expiresAt, idleAt);
    this.timer = setTimeout(() => {
      this.check();
      this.arm();
    }, Math.max(next - Date.now(), 10));
    this.timer.unref();
  }
}
