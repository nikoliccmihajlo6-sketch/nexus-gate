import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";

const SESSION_COOKIE_NAME = "nexus_session";

const HTML_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
};

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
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

function verifySessionToken(token, secret) {
  if (!token || !secret || !token.includes(".")) return null;
  const [payloadB64, sig] = token.split(".");
  if (!payloadB64 || !sig) return null;

  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(payloadB64, "utf8")
    .digest("base64url");

  const sigBuf = Buffer.from(sig, "utf8");
  const expectedBuf = Buffer.from(expectedSig, "utf8");
  if (sigBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

  try {
    const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
    if (!payload?.kh || typeof payload.kh !== "string") return null;

    if (typeof payload.exp === "number") {
      // Podrška i za sekunde (iz verify-key.mjs) i za milisekunde
      const expMs = payload.exp < 1e12 ? payload.exp * 1000 : payload.exp;
      if (Date.now() >= expMs) return null;
    }

    return payload;
  } catch {
    return null;
  }
}

async function supabaseSelect(baseUrl, serviceRoleKey, pathAndQuery) {
  const res = await fetch(`${baseUrl}/rest/v1/${pathAndQuery}`, {
    method: "GET",
    headers: {
      apikey: serviceRoleKey,
      Authorization: `Bearer ${serviceRoleKey}`,
      Accept: "application/json",
    },
  });

  if (!res.ok) {
    throw new Error(`Supabase ${res.status}`);
  }

  const data = await res.json();
  return Array.isArray(data) ? data : [];
}

async function loadPrivateHtml() {
  const candidates = [
    path.join(process.cwd(), "public", "app", "index.html"),
    path.join(process.cwd(), "app", "index.html"),
    path.join(process.cwd(), "private", "index.html"),
    path.join(process.cwd(), "netlify", "private", "index.html"),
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
  const authPepper = (process.env.AUTH_PEPPER || "").trim();
  const sessionSecret = (process.env.SESSION_SECRET || authPepper).trim();

  if (!supabaseUrl || !serviceRoleKey || !authPepper || !sessionSecret) {
    return new Response(JSON.stringify({ ok: false, error: "Missing server configuration" }), {
      status: 500,
      headers: JSON_HEADERS,
    });
  }

  const cookieHeader = request.headers.get("cookie") || "";
  const rawToken = getCookie(cookieHeader, SESSION_COOKIE_NAME);
  const session = verifySessionToken(rawToken, sessionSecret);

  if (!session) {
    return new Response(JSON.stringify({ ok: false, error: "Unauthorized" }), {
      status: 401,
      headers: JSON_HEADERS,
    });
  }

  try {
    const encodedHash = encodeURIComponent(session.kh);

    const blacklisted = await supabaseSelect(
      supabaseUrl,
      serviceRoleKey,
      `blacklisted_keys?select=key_hash&key_hash=eq.${encodedHash}&limit=1`
    );
    if (blacklisted.length > 0) {
      return new Response(JSON.stringify({ ok: false, error: "Key is blacklisted" }), {
        status: 403,
        headers: JSON_HEADERS,
      });
    }

    const rows = await supabaseSelect(
      supabaseUrl,
      serviceRoleKey,
      `access_keys?select=key_hash,expires_at&key_hash=eq.${encodedHash}&limit=1`
    );
    const row = rows[0];
    const notExpired = !row?.expires_at || Date.now() < Date.parse(row.expires_at);

    if (!row || !notExpired) {
      return new Response(JSON.stringify({ ok: false, error: "Forbidden" }), {
        status: 403,
        headers: JSON_HEADERS,
      });
    }

    const html = await loadPrivateHtml();
    if (!html) {
      return new Response(JSON.stringify({ ok: false, error: "Private index.html not found" }), {
        status: 404,
        headers: JSON_HEADERS,
      });
    }

    return new Response(html, { status: 200, headers: HTML_HEADERS });
  } catch (err) {
    return new Response(
      JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }),
      { status: 502, headers: JSON_HEADERS }
    );
  }
}
