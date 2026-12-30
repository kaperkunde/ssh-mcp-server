import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { getOAuthProtectedResourceMetadataUrl, oauthMetadataResponse } from "@modelcontextprotocol/server";
import { Logger } from "../utils/logger.js";
import type { LoginConfig } from "./config.js";
import { decryptPrivateKey } from "./crypto.js";
import { clientKey, SignInLimiter } from "./limiter.js";
import { LoginSession, signedInRequest, type SignedInRequest } from "./session.js";

/** Applied before a body is read into memory. */
export const MAX_LOGIN_BODY_BYTES = 4096;
const MAX_WAITING = 6;
const MAX_WAITING_AFTER_FAILURES = 3;
const CSRF_COOKIE = "__Host-ssh-mcp-login";
const STYLE = "body{font:16px/1.5 system-ui,sans-serif;max-width:26rem;margin:10vh auto;padding:0 1rem}" +
  "input,button{font:inherit;width:100%;box-sizing:border-box;padding:.6rem;margin:.5rem 0}[role=alert]{color:#b00020}";
const PAGE_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  "Content-Security-Policy": `default-src 'none'; style-src 'sha256-${
    createHash("sha256").update(STYLE).digest("base64")}'; base-uri 'none'; frame-ancestors 'none'`,
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  // Not no-referrer: browsers would then send "Origin: null" with the form.
  "Referrer-Policy": "same-origin",
};

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

function same(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

function json(status: number, body: unknown): Response {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

function refuse(status: number, message: string, headers: Record<string, string> = {}): Response {
  return new Response(message, {
    status,
    headers: { ...PAGE_HEADERS, "Content-Type": "text/plain; charset=utf-8", ...headers },
  });
}

async function readForm(request: Request): Promise<URLSearchParams | undefined> {
  const type = request.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  if (type !== "application/x-www-form-urlencoded") return undefined;
  return new URLSearchParams(await request.text());
}

interface AuthorizationRequest {
  challenge: string;
  redirectUri: string;
  state: string | null;
}

/**
 * The smallest OAuth 2.1 authorization server that lets one known client sign in: authorization
 * code with PKCE S256, no client registration, no refresh token. Entering the passphrase that
 * decrypts the SSH key is the login.
 */
export class LoginServer {
  private readonly limiter = new SignInLimiter();
  private readonly session: LoginSession;
  private readonly waiting = new Set<string>();
  private queue: Promise<unknown> = Promise.resolve();
  private readonly issuer: string;
  private readonly resource: URL;
  readonly challenge: string;

  constructor(private readonly config: LoginConfig, mcpPath: string, onLock: () => void) {
    this.issuer = new URL(config.publicUrl).origin;
    this.resource = new URL(mcpPath, this.issuer);
    this.challenge = `Bearer resource_metadata="${getOAuthProtectedResourceMetadataUrl(this.resource)}"`;
    this.session = new LoginSession(config.lifetimeMs, config.idleMs, onLock);
  }

  open(authorization: string | undefined, clientIp: string): SignedInRequest | undefined {
    const token = /^Bearer +(\S+) *$/i.exec(authorization ?? "")?.[1] ?? "";
    return this.session.open(token, clientIp);
  }

  run<T>(request: SignedInRequest, work: () => Promise<T>): Promise<T> {
    return signedInRequest.run(request, work);
  }

  close(): void {
    this.session.lock("shutdown");
  }

  /** Undefined for a path that is not part of signing in. */
  async handle(request: Request, clientIp: string): Promise<Response | undefined> {
    const url = new URL(request.url);
    if (url.pathname === "/authorize") return this.authorize(request, url, clientIp);
    if (url.pathname === "/token") return this.token(request);
    if (url.pathname === "/unlock") return this.config.manualToken ? this.manualUnlock(request, url, clientIp) : undefined;
    return oauthMetadataResponse(request, {
      resourceServerUrl: this.resource,
      oauthMetadata: {
        issuer: this.issuer,
        authorization_endpoint: `${this.issuer}/authorize`,
        token_endpoint: `${this.issuer}/token`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        authorization_response_iss_parameter_supported: true,
      },
    });
  }

  private parse(query: URLSearchParams): AuthorizationRequest | string {
    const names = [...query.keys()];
    if (new Set(names).size !== names.length) return "A parameter is repeated";
    const redirectUri = query.get("redirect_uri") ?? "";
    if (!same(query.get("client_id") ?? "", this.config.clientId)) return "Unknown client";
    if (!this.config.redirectUris.includes(redirectUri)) return "This redirect address is not allowed";
    if (query.get("response_type") !== "code") return "response_type must be code";
    const challenge = query.get("code_challenge") ?? "";
    if (query.get("code_challenge_method") !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) {
      return "PKCE with S256 is required";
    }
    if (!this.isResource(query.get("resource"))) return "This server does not serve that resource";
    return { challenge, redirectUri, state: query.get("state") };
  }

  private isResource(value: string | null): boolean {
    return value === null || value.replace(/\/$/, "") === this.resource.href.replace(/\/$/, "");
  }

  private async authorize(request: Request, url: URL, clientIp: string): Promise<Response> {
    if (request.method !== "GET" && request.method !== "POST") {
      return refuse(405, "Method not allowed", { Allow: "GET, POST" });
    }
    const parsed = this.parse(url.searchParams);
    if (typeof parsed === "string") return refuse(400, parsed);
    if (request.method === "GET") return this.page(url, parsed);

    const passphrase = await this.verifiedPassphrase(request);
    if (passphrase === undefined) return refuse(403, "This form did not come from the sign-in page. Start again from the app.");

    const result = await this.signIn(passphrase, clientIp);
    if (typeof result === "number") {
      const seconds = Math.ceil(result / 1000);
      return this.page(url, parsed, `Too many attempts. Try again in ${seconds} seconds.`, 429, {
        "Retry-After": String(seconds),
      });
    }
    if (!result) return this.page(url, parsed, "That passphrase is not right.", 401);

    const target = new URL(parsed.redirectUri);
    target.searchParams.set("code", this.session.createCode(result, parsed.challenge, parsed.redirectUri));
    if (parsed.state !== null) target.searchParams.set("state", parsed.state);
    target.searchParams.set("iss", this.issuer);
    return new Response(null, { status: 303, headers: { Location: target.href, "Cache-Control": "no-store" } });
  }

  // Both login methods use the same origin, CSRF, passphrase and rate-limit checks.
  private async verifiedPassphrase(request: Request): Promise<string | undefined> {
    const form = await readForm(request);
    const cookie = request.headers.get("cookie")?.split(/; */)
      .find((entry) => entry.startsWith(`${CSRF_COOKIE}=`))?.slice(CSRF_COOKIE.length + 1);
    if (!form || !cookie || !same(cookie, form.get("csrf") ?? "") || request.headers.get("origin") !== this.issuer) {
      return undefined;
    }
    return form.get("passphrase") ?? "";
  }

  /** Header-only clients cannot do OAuth. An owner may explicitly enable this browser-only fallback. */
  private async manualUnlock(request: Request, url: URL, clientIp: string): Promise<Response> {
    if (request.method !== "GET" && request.method !== "POST") {
      return refuse(405, "Method not allowed", { Allow: "GET, POST" });
    }
    if ([...url.searchParams.keys()].length !== 1 || !same(url.searchParams.get("client_id") ?? "", this.config.clientId)) {
      return refuse(400, "Unknown client");
    }
    if (request.method === "GET") return this.page(url, undefined);
    const passphrase = await this.verifiedPassphrase(request);
    if (passphrase === undefined) return refuse(403, "This form did not come from the sign-in page. Start again from the app.");
    const result = await this.signIn(passphrase, clientIp);
    if (typeof result === "number") {
      const seconds = Math.ceil(result / 1000);
      return this.page(url, undefined, `Too many attempts. Try again in ${seconds} seconds.`, 429, { "Retry-After": String(seconds) });
    }
    if (!result) return this.page(url, undefined, "That passphrase is not right.", 401);
    const { accessToken, expiresIn } = this.session.start(result);
    // Never put this token in a URL, a log, a cookie, or persistent server storage.
    const body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>SSH access unlocked</title><style>${STYLE}</style></head><body><main>
<h1>SSH access unlocked</h1><p>In your MCP client, set the Authorization header to this value. It expires in at most ${expiresIn} seconds, or earlier on idle, lock, restart or another sign-in. Never share it in chat.</p>
<label>Authorization value <input type="text" readonly autocomplete="off" spellcheck="false" value="Bearer ${escapeHtml(accessToken)}"></label>
<p>Close this browser tab after copying the value.</p></main></body></html>`;
    return new Response(body, { status: 200, headers: { ...PAGE_HEADERS, "Referrer-Policy": "no-referrer" } });
  }

  /** The key, undefined for a wrong passphrase, or how long to wait in milliseconds. */
  private async signIn(passphrase: string, clientIp: string): Promise<Buffer | number | undefined> {
    const wait = this.limiter.waitFor(clientIp);
    if (wait > 0) return wait;
    // One attempt at a time per client, and one derivation at a time overall: each takes 128 MiB.
    // Clients that failed before get only part of the queue. Enough new clients can still fill it.
    const client = clientKey(clientIp);
    const places = this.limiter.hasFailed(clientIp) ? MAX_WAITING_AFTER_FAILURES : MAX_WAITING;
    if (this.waiting.has(client) || this.waiting.size >= places) return 5000;
    this.waiting.add(client);
    const attempt = this.queue.then(async () => {
      await sleep(this.limiter.delay());
      const key = await decryptPrivateKey(this.config.encryptedKey, passphrase);
      if (key) this.limiter.succeed(clientIp);
      else this.limiter.fail(clientIp);
      Logger.log(`AUDIT ${JSON.stringify({ event: "sign-in", clientIp, ok: key !== undefined })}`);
      return key;
    });
    this.queue = attempt.catch(() => undefined);
    try {
      return await attempt;
    } finally {
      this.waiting.delete(client);
    }
  }

  private page(
    url: URL,
    request: AuthorizationRequest | undefined,
    problem = "",
    status = 200,
    headers: Record<string, string> = {},
  ): Response {
    const csrf = randomBytes(32).toString("base64url");
    const destination = request ? escapeHtml(new URL(request.redirectUri).host) : undefined;
    const minutes = Math.max(1, Math.round(this.config.lifetimeMs / 60_000));
    const body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Unlock SSH access</title><style>${STYLE}</style></head><body><main>
<h1>Unlock SSH access</h1>
${request ? `<p>The app at <strong>${destination}</strong> asks to run commands over SSH, for at most ${minutes} minutes.</p>` : `<p>Unlock a temporary Authorization header for your MCP client, for at most ${minutes} minutes.</p>`}
<p>Continue only if you just started this yourself. Otherwise close this page.</p>
${problem ? `<p role="alert">${escapeHtml(problem)}</p>` : ""}
<form method="post" action="${escapeHtml(url.pathname + url.search)}">
<input type="hidden" name="csrf" value="${csrf}">
<label>Passphrase <input type="password" name="passphrase" required autofocus autocomplete="current-password" autocapitalize="none" spellcheck="false"></label>
<button>Unlock</button>
</form></main></body></html>`;
    return new Response(body, {
      status,
      headers: {
        ...PAGE_HEADERS,
        "Set-Cookie": `${CSRF_COOKIE}=${csrf}; Path=/; Secure; HttpOnly; SameSite=Strict`,
        ...headers,
      },
    });
  }

  private async token(request: Request): Promise<Response> {
    if (request.method !== "POST") return refuse(405, "Method not allowed", { Allow: "POST" });
    const form = await readForm(request);
    if (!form) return json(400, { error: "invalid_request" });
    if (!same(form.get("client_id") ?? "", this.config.clientId)) return json(401, { error: "invalid_client" });
    if (form.get("grant_type") !== "authorization_code") return json(400, { error: "unsupported_grant_type" });
    if (!this.isResource(form.get("resource"))) return json(400, { error: "invalid_target" });
    const redeemed = this.session.redeemCode(
      form.get("code") ?? "",
      form.get("code_verifier") ?? "",
      form.get("redirect_uri") ?? undefined,
    );
    if (!redeemed) return json(400, { error: "invalid_grant" });
    return json(200, { access_token: redeemed.accessToken, token_type: "Bearer", expires_in: redeemed.expiresIn });
  }
}
