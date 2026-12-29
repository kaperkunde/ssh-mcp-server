import { isIPv6 } from "node:net";

const FREE_ATTEMPTS = 3;
const FIRST_WAIT_MS = 10_000;
const LONGEST_WAIT_MS = 15 * 60_000;
const FORGET_AFTER_MS = 60 * 60_000;
const MAX_CLIENTS = 10_000;
const GLOBAL_WINDOW_MS = 60_000;
const GLOBAL_FAILURES = 10;
const GLOBAL_DELAY_MS = 5_000;

/** One IPv6 customer usually has a whole /64, so that counts as one client. */
export function clientKey(ip: string): string {
  if (!isIPv6(ip)) return ip;
  const [head, tail = ""] = ip.split("%")[0].split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const zeros = ip.includes("::") ? Math.max(0, 8 - left.length - right.length) : 0;
  return [...left, ...Array<string>(zeros).fill("0"), ...right]
    .slice(0, 4)
    .map((part) => parseInt(part, 16).toString(16))
    .join(":") + "::/64";
}

/**
 * Slows down guessing. A client that keeps failing waits longer each time. Many failures from
 * everywhere add a delay to every attempt, but do not refuse a client that has not failed itself.
 */
export class SignInLimiter {
  private readonly clients = new Map<string, { failures: number; until: number; seen: number }>();
  private recent: number[] = [];

  constructor(private readonly now: () => number = Date.now) {}

  /** Milliseconds this client still has to wait; 0 when it may try. */
  waitFor(ip: string): number {
    return Math.max(0, (this.clients.get(clientKey(ip))?.until ?? 0) - this.now());
  }

  hasFailed(ip: string): boolean {
    return this.clients.has(clientKey(ip));
  }

  /** Extra delay before any attempt is handled. */
  delay(): number {
    this.recent = this.recent.filter((time) => time > this.now() - GLOBAL_WINDOW_MS);
    return this.recent.length >= GLOBAL_FAILURES ? GLOBAL_DELAY_MS : 0;
  }

  fail(ip: string): void {
    const now = this.now();
    this.recent.push(now);
    const key = clientKey(ip);
    const before = this.clients.get(key);
    const failures = (before && before.seen > now - FORGET_AFTER_MS ? before.failures : 0) + 1;
    const wait = failures < FREE_ATTEMPTS
      ? 0
      : Math.min(LONGEST_WAIT_MS, FIRST_WAIT_MS * 2 ** (failures - FREE_ATTEMPTS));
    // Re-inserting keeps the map ordered by last failure, so the first entry is the oldest.
    this.clients.delete(key);
    this.clients.set(key, { failures, until: now + wait, seen: now });
    if (this.clients.size > MAX_CLIENTS) this.clients.delete(this.clients.keys().next().value as string);
  }

  succeed(ip: string): void {
    this.clients.delete(clientKey(ip));
  }
}
