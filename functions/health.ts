interface Env {
  ECDAT_API_ORIGIN: string;
}

export const onRequest: PagesFunction<Env> = async ({ env }) => {
  if (!env.ECDAT_API_ORIGIN) {
    return new Response(JSON.stringify({
      detail: "ECDAT_API_ORIGIN is not configured in Cloudflare Pages yet.",
    }), {
      status: 503,
      headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
    });
  }

  try {
    const origin = new URL(env.ECDAT_API_ORIGIN);
    if (origin.protocol !== "https:") throw new Error("HTTPS is required");
    return await fetch(new URL("/health", origin), { method: "GET" });
  } catch {
    return new Response(JSON.stringify({ detail: "The ECDAT API health endpoint could not be reached." }), {
      status: 502,
      headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
    });
  }
};
