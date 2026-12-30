import { readFileSync } from "node:fs";

let cachedVersion: string | undefined;

export function fosterVersion(): string {
  if (cachedVersion) return cachedVersion;
  try {
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version?: string };
    cachedVersion = pkg.version ?? "0.0.0";
  } catch {
    cachedVersion = "0.0.0";
  }
  return cachedVersion;
}

/** ecosyste.ms blocks anonymous default user agents, so every request identifies Foster. */
export function userAgent(): string {
  return `foster-oss/${fosterVersion()} (+https://github.com/foster-oss/foster)`;
}

export class HttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly url: string,
    message: string,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

export interface FetchJsonOptions {
  method?: "GET" | "POST";
  body?: unknown;
  timeoutMs?: number;
  retries?: number;
  headers?: Record<string, string>;
  /** Return the body as text: Maven Central answers in XML. */
  text?: boolean;
  /** Gives up, without another try, once this is aborted. */
  signal?: AbortSignal;
}

export async function fetchJson<T>(url: string, opts: FetchJsonOptions = {}): Promise<T> {
  const { method = "GET", body, timeoutMs = 30_000, retries = 2, headers, signal } = opts;
  let lastError: unknown;
  for (let attempt = 0; attempt <= retries; attempt++) {
    signal?.throwIfAborted();
    // AbortSignal.any() does this, but not in every Node 20
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(new DOMException("The operation was aborted due to timeout", "TimeoutError")), timeoutMs).unref();
    const cancel = () => stop.abort(signal!.reason);
    signal?.addEventListener("abort", cancel);
    try {
      const res = await fetch(url, {
        method,
        headers: {
          "User-Agent": userAgent(),
          Accept: "application/json",
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: stop.signal,
      });
      // an error page nobody reads keeps the connection, and with it the process, open for as long as the server likes
      if (!res.ok) await res.body?.cancel().catch(() => {});
      if (res.status === 404) {
        throw new HttpError(404, url, `Not found: ${url}`);
      }
      if (res.status === 429 || res.status >= 500) {
        lastError = new HttpError(res.status, url, `HTTP ${res.status} from ${url}`);
        if (attempt < retries) await sleep(500 * 2 ** attempt);
        continue;
      }
      if (!res.ok) {
        throw new HttpError(res.status, url, `HTTP ${res.status} from ${url}`);
      }
      return (opts.text ? await res.text() : await res.json()) as T;
    } catch (err) {
      if (signal?.aborted || (err instanceof HttpError && err.status !== 429 && err.status < 500)) throw err;
      lastError = err;
      if (attempt < retries) await sleep(500 * 2 ** attempt);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", cancel);
    }
  }
  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Run async work over items with a fixed concurrency limit, preserving order. */
export async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (true) {
      const i = next++;
      if (i >= items.length) return;
      results[i] = await fn(items[i] as T, i);
    }
  });
  await Promise.all(workers);
  return results;
}
