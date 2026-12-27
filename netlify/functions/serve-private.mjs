import fs from "node:fs/promises";
import path from "node:path";

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
};

const HTML_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
};

function normalizeSupabaseUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  return rawUrl.trim().replace(/\/+$/, "").replace(/\/rest\/v1$/i, "");
}

function getCookie(cookieHeader, name) {
  if (!cookieHeader) return "";
  const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : "";
}

async function supabaseSelect(baseUrl, serviceRoleKey, query) {
  const res = await fetch(`${baseUrl}/rest/v1/${query}`, {
    method: "GET",
    headers: {
      apikey: serviceRoleKey,
      Authorization: `Bearer ${serviceRoleKey}`,
      Accept: "application/json",
    },
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Supabase ${res.status}: ${errText}`);
  }

  const data = await res.json();
  return Array.isArray(data) ? data : [];
}

async function loadPrivateHtml() {
  const candidates = [
    path.join(process.cwd(), "private", "index.html"),
    path.join(process.cwd(), "netlify", "private", "index.html"),
    path.join(process.cwd(), "src", "private", "index.html"),
  ];

  for (const filePath of candidates) {
    try {
      return await fs.readFile(filePath, "utf8");
    } catch {
      // probaj sledeću putanju
    }
  }

  return null;
}

export default async function handler(request) {
  const supabaseUrl = normalizeSupabaseUrl(process.env.SUPABASE_URL);
  const serviceRoleKey = (process.env.SUPABASE_SERVICE_ROLE_KEY || "").trim();

  if (!supabaseUrl || !serviceRoleKey) {
    return new Response(
      JSON.stringify({ ok: false, error: "Missing Supabase configuration" }),
      { status: 500, headers: JSON_HEADERS }
    );
  }

  const url = new URL(request.url);
  const cookieHeader = request.headers.get("cookie") || "";
  const keyHash = (
    request.headers.get("x-key-hash") ||
    url.searchParams.get("key_hash") ||
    getCookie(cookieHeader, "nexus_key_hash") ||
    getCookie(cookieHeader, "nx_key_hash") ||
    ""
  ).trim();

  if (!keyHash) {
    return new Response(
      JSON.stringify({ ok: false, error: "Unauthorized" }),
      { status: 401, headers: JSON_HEADERS }
    );
  }

  try {
    const encodedHash = encodeURIComponent(keyHash);

    // 1. Blacklist provera
    const blacklisted = await supabaseSelect(
      supabaseUrl,
      serviceRoleKey,
      `blacklisted_keys?select=key_hash&key_hash=eq.${encodedHash}&limit=1`
    );
    if (blacklisted.length > 0) {
      return new Response(
        JSON.stringify({ ok: false, error: "Key is blacklisted" }),
        { status: 403, headers: JSON_HEADERS }
      );
    }

    // 2. Access key provera
    const rows = await supabaseSelect(
      supabaseUrl,
      serviceRoleKey,
      `access_keys?select=active,expires_at,label,discord_user_id&key_hash=eq.${encodedHash}&limit=1`
    );
    const row = rows[0];
    const notExpired = !row?.expires_at || Date.now() < Date.parse(row.expires_at);

    if (!row || row.active !== true || !notExpired) {
      return new Response(
        JSON.stringify({ ok: false, error: "Forbidden" }),
        { status: 403, headers: JSON_HEADERS }
      );
    }

    // 3. Vrati privatni HTML ako postoji, inače čist HTML odgovor
    const html = await loadPrivateHtml();
    if (html) {
      return new Response(html, { status: 200, headers: HTML_HEADERS });
    }

    return new Response(
      `<!doctype html><html><head><meta charset="utf-8"><title>Nexus Gate</title></head><body><h1>Access Granted</h1><p>Label: ${row.label || "N/A"}</p></body></html>`,
      { status: 200, headers: HTML_HEADERS }
    );
  } catch (err) {
    return new Response(
      JSON.stringify({
        ok: false,
        error: "Upstream verification failed",
        details: err instanceof Error ? err.message : String(err),
      }),
      { status: 502, headers: JSON_HEADERS }
    );
  }
}
