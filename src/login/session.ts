import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { Logger } from "../utils/logger.js";
import { unwrapKey, wrapKey } from "./crypto.js";

const CODE_LIFETIME_MS = 60_000;

/** What one signed-in request may use, for as long as its session lasts. */
export interface SignedInRequest {
  clientIp: string;
  /** False once the server locked or someone signed in again, also halfway through a request. */
  isCurrent: () => boolean;
  /** Decrypts the key for a new SSH connection. The caller wipes the buffer. */
  readKey: () => Buffer | undefined;
  /** Keeps the session from going idle while work runs on a host. */
  hold: <T>(work: () => Promise<T>) => Promise<T>;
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

/**
 * Holds the private key of the one signed-in session, encrypted under its access token.
 * A new sign-in replaces the session before it.
 */
export class LoginSession {
  private grant?: Grant;
  private session?: Session;
  private timer?: NodeJS.Timeout;
  private working = 0;

  constructor(
    private readonly lifetimeMs: number,
    private readonly idleMs: number,
    /** Closes every SSH connection. */
    private readonly onLock: () => void,
    private readonly codeLifetimeMs = CODE_LIFETIME_MS,
  ) {}

  /** Trades the decrypted key for a single-use authorization code. */
  createCode(privateKey: Buffer, challenge: string, redirectUri: string): string {
    this.dropGrant();
    const code = randomToken();
    const timer = setTimeout(() => this.dropGrant(), this.codeLifetimeMs);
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

    return this.start(privateKey);
  }

  /** Issue the same bounded session after a verified, interactive passphrase sign-in. */
  start(privateKey: Buffer): { accessToken: string; expiresIn: number } {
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
    this.touch(session);
    const isCurrent = () => session === this.session;
    return {
      clientIp,
      isCurrent,
      readKey: () => isCurrent() ? unwrapKey(session.wrappedKey, token) : undefined,
      hold: (work) => this.hold(session, work),
      lock: () => { if (isCurrent()) this.lock("the lock tool"); },
    };
  }

  lock(reason: string): void {
    clearTimeout(this.timer);
    this.dropGrant();
    if (!this.session) return;
    this.session = undefined;
    this.working = 0;
    this.onLock();
    Logger.log(`AUDIT ${JSON.stringify({ event: "locked", reason })}`);
  }

  // Only work on a host counts as use. An open stream or a slow request does not.
  private async hold<T>(session: Session, work: () => Promise<T>): Promise<T> {
    if (session !== this.session) return work();
    this.working++;
    this.arm();
    try {
      return await work();
    } finally {
      if (session === this.session) {
        this.working--;
        this.touch(session);
      }
    }
  }

  private touch(session: Session): void {
    session.idleAt = Date.now() + this.idleMs;
    this.arm();
  }

  private dropGrant(): void {
    clearTimeout(this.grant?.timer);
    this.grant = undefined;
  }

  // Running work keeps the session from going idle, never from expiring.
  private check(): void {
    if (!this.session) return;
    const now = Date.now();
    if (now >= this.session.expiresAt) this.lock("the session expired");
    else if (this.working === 0 && now >= this.session.idleAt) this.lock("no use");
  }

  private arm(): void {
    clearTimeout(this.timer);
    if (!this.session) return;
    const { expiresAt, idleAt } = this.session;
    const next = this.working > 0 ? expiresAt : Math.min(expiresAt, idleAt);
    this.timer = setTimeout(() => {
      this.check();
      this.arm();
    }, Math.max(next - Date.now(), 10));
    this.timer.unref();
  }
}
