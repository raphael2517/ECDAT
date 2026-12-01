interface Env {
  ECDAT_API_ORIGIN: string;
  ECDAT_API_KEY: string;
  DEMO_LIMITS: KVNamespace;
}

const DEMO_TARGET = "https://github.com/raphael2517/ECDAT";
const SCAN_COOLDOWN_SECONDS = 60 * 60;
const SCAN_OWNER_TTL_SECONDS = 24 * 60 * 60;

function json(body: unknown, status: number, extraHeaders: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders,
    },
  });
}

function normalizeTarget(value: unknown): string {
  if (typeof value !== "string") return "";
  return value.trim().replace(/\.git$/i, "").replace(/\/+$/, "").toLowerCase();
}

function apiUrl(requestUrl: string, apiOrigin: string): URL {
  const incoming = new URL(requestUrl);
  const origin = new URL(apiOrigin);
  if (origin.protocol !== "https:") {
    throw new Error("ECDAT_API_ORIGIN must use HTTPS");
  }
  return new URL(incoming.pathname + incoming.search, origin);
}

function scanIdFromPath(pathname: string): string | null {
  const patterns = [
    /^\/api\/risk\/recalculate\/([^/]+)$/,
    /^\/api\/(?:scan|cbom|risk|benchmark|recommendations|report)\/([^/]+)(?:\/.*)?$/,
  ];

  for (const pattern of patterns) {
    const match = pathname.match(pattern);
    if (match?.[1]) return decodeURIComponent(match[1]);
  }
  return null;
}

async function proxyRequest(
  request: Request,
  env: Env,
  bodyOverride?: Record<string, unknown>,
): Promise<Response> {
  const upstreamUrl = apiUrl(request.url, env.ECDAT_API_ORIGIN);
  const isWebSocket = request.headers.get("upgrade")?.toLowerCase() === "websocket";

  if (isWebSocket) {
    // The browser WebSocket API cannot attach X-ECDAT-Key. The backend's
    // WebSocket auth accepts the key in the query string instead.
    upstreamUrl.searchParams.set("key", env.ECDAT_API_KEY);
    return fetch(new Request(upstreamUrl.toString(), request));
  }

  const headers = new Headers(request.headers);
  headers.set("X-ECDAT-Key", env.ECDAT_API_KEY);
  headers.delete("host");

  if (bodyOverride) {
    headers.set("content-type", "application/json");
    return fetch(new Request(upstreamUrl.toString(), {
      method: "POST",
      headers,
      body: JSON.stringify(bodyOverride),
      redirect: "manual",
    }));
  }

  return fetch(new Request(upstreamUrl.toString(), {
    method: request.method,
    headers,
    body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
    redirect: "manual",
  }));
}

export const onRequest: PagesFunction<Env> = async ({ request, env }) => {
  if (!env.ECDAT_API_ORIGIN || !env.ECDAT_API_KEY || !env.DEMO_LIMITS) {
    return json({
      detail: "The ECDAT demo API is not configured yet. Set ECDAT_API_ORIGIN, ECDAT_API_KEY, and the DEMO_LIMITS KV binding in Cloudflare Pages.",
    }, 503);
  }

  const incoming = new URL(request.url);
  const clientIp = request.headers.get("cf-connecting-ip");

  // Return only scans started from this visitor's IP. The scanner itself is
  // shared by the demo, so do not expose other visitors' scan IDs or results.
  if (incoming.pathname === "/api/scan" && request.method === "GET") {
    if (!clientIp) return json([], 200);
    try {
      const response = await proxyRequest(request, env);
      if (!response.ok) return response;
      const scans = await response.clone().json() as Array<{ scan_id?: string }>;
      const owned = await Promise.all(scans.map(async (scan) => {
        if (!scan.scan_id) return false;
        return (await env.DEMO_LIMITS.get(`scan-owner:${scan.scan_id}`)) === clientIp;
      }));
      return json(scans.filter((_scan, index) => owned[index]), response.status);
    } catch {
      return json({ detail: "The ECDAT API could not be reached." }, 502);
    }
  }

  // Every read, status poll, result request, cancellation, rerisk, or
  // WebSocket subscription must refer to a scan owned by this visitor.
  const requestedScanId = scanIdFromPath(incoming.pathname);
  if (requestedScanId) {
    if (!clientIp) return json({ detail: "Unknown scan." }, 404);
    try {
      const owner = await env.DEMO_LIMITS.get(`scan-owner:${requestedScanId}`);
      if (owner !== clientIp) return json({ detail: "Unknown scan." }, 404);
    } catch {
      return json({ detail: "Demo protection is temporarily unavailable." }, 503);
    }
  }

  if (incoming.pathname === "/api/scan" && request.method === "POST") {
    let payload: Record<string, unknown>;
    try {
      payload = await request.json() as Record<string, unknown>;
    } catch {
      return json({ detail: "Request body must be valid JSON." }, 400);
    }

    // This public demo deliberately scans only its own public source tree.
    // Arbitrary targets, local paths, archives, and container images are not
    // accepted through the public proxy.
    if (normalizeTarget(payload.target) !== normalizeTarget(DEMO_TARGET)) {
      return json({
        detail: "Public demo scans are limited to the ECDAT GitHub repository.",
      }, 403);
    }

    if (!clientIp) {
      return json({ detail: "Unable to identify the client for demo rate limiting." }, 503);
    }

    const cooldownKey = `scan-cooldown:${clientIp}`;
    try {
      const recentScan = await env.DEMO_LIMITS.get(cooldownKey);
      if (recentScan) {
        return json({
          detail: "This IP has already started a demo scan recently. Please try again in about an hour.",
        }, 429, { "retry-after": String(SCAN_COOLDOWN_SECONDS) });
      }
    } catch {
      // Fail closed: if rate-limit storage is unavailable, do not expose the
      // resource-intensive scanner without its public-demo guard.
      return json({ detail: "Demo protection is temporarily unavailable. Please try again later." }, 503);
    }

    const safePayload = {
      ...payload,
      target: DEMO_TARGET,
      run_benchmarks: false,
      iterations: 10,
      fast_bench: true,
    };

    try {
      const response = await proxyRequest(request, env, safePayload);
      if (response.status === 202) {
        const accepted = await response.clone().json() as { scan_id?: string };
        if (accepted.scan_id) {
          await env.DEMO_LIMITS.put(`scan-owner:${accepted.scan_id}`, clientIp, {
            expirationTtl: SCAN_OWNER_TTL_SECONDS,
          });
        }
        await env.DEMO_LIMITS.put(cooldownKey, "1", {
          expirationTtl: SCAN_COOLDOWN_SECONDS,
        });
      }
      return response;
    } catch {
      return json({ detail: "The ECDAT API could not be reached." }, 502);
    }
  }

  try {
    return await proxyRequest(request, env);
  } catch {
    return json({ detail: "The ECDAT API could not be reached." }, 502);
  }
};
