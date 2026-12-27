const crypto = require("crypto");

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
};

function jsonResponse(statusCode, payload) {
  return {
    statusCode,
    headers: CORS_HEADERS,
    body: JSON.stringify(payload),
  };
}

function normalizeSupabaseUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  return rawUrl.trim().replace(/\/+$/, "").replace(/\/rest\/v1$/i, "");
}

function hashKey(rawKey, pepper) {
  return crypto
    .createHmac("sha256", pepper)
    .update(rawKey.trim(), "utf8")
    .digest("hex");
}

function timingSafeHexEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

async function supabaseSelect(baseUrl, serviceRoleKey, pathAndQuery) {
  const url = `${baseUrl}/rest/v1/${pathAndQuery}`;
  const res = await fetch(url, {
    method: "GET",
    headers: {
      apikey: serviceRoleKey,
      Authorization: `Bearer ${serviceRoleKey}`,
      Accept: "application/json",
    },
  });

  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }

  if (!res.ok) {
    throw new Error(`Supabase ${res.status}: ${typeof data === "string" ? data : JSON.stringify(data)}`);
  }

  return Array.isArray(data) ? data : [];
}

exports.handler = async (event) => {
  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers: CORS_HEADERS, body: "" };
  }

  if (event.httpMethod !== "POST") {
    return jsonResponse(405, { valid: false, error: "Method not allowed" });
  }

  const supabaseUrl = normalizeSupabaseUrl(process.env.SUPABASE_URL);
  const serviceRoleKey = (process.env.SUPABASE_SERVICE_ROLE_KEY || "").trim();
  const authPepper = (process.env.AUTH_PEPPER || "").trim();

  if (!supabaseUrl || !serviceRoleKey || !authPepper) {
    return jsonResponse(500, {
      valid: false,
      error: "Missing server configuration (SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, or AUTH_PEPPER)",
    });
  }

  let body = {};
  try {
    body = event.body ? JSON.parse(event.body) : {};
  } catch {
    return jsonResponse(400, { valid: false, error: "Invalid JSON body" });
  }

  const rawKey = typeof body.key === "string" ? body.key.trim() : "";
  if (!rawKey) {
    return jsonResponse(400, { valid: false, error: "Key is required" });
  }

  const keyHash = hashKey(rawKey, authPepper);

  try {
    const encodedHash = encodeURIComponent(keyHash);

    // 1. Proveri blacklist
    const blacklisted = await supabaseSelect(
      supabaseUrl,
      serviceRoleKey,
      `blacklisted_keys?select=key_hash,reason&key_hash=eq.${encodedHash}&limit=1`
    );

    if (blacklisted.some((row) => timingSafeHexEqual(row.key_hash, keyHash))) {
      return jsonResponse(403, {
        valid: false,
        reason: "blacklisted",
        error: "Key is blacklisted",
      });
    }

    // 2. Proveri access_keys
    const rows = await supabaseSelect(
      supabaseUrl,
      serviceRoleKey,
      `access_keys?select=id,key_hash,label,discord_user_id,active,expires_at&key_hash=eq.${encodedHash}&limit=1`
    );

    const record = rows.find((row) => timingSafeHexEqual(row.key_hash, keyHash));
    if (!record) {
      return jsonResponse(401, { valid: false, error: "Invalid key" });
    }

    if (record.active !== true) {
      return jsonResponse(403, { valid: false, error: "Key is inactive" });
    }

    if (record.expires_at) {
      const expiresMs = Date.parse(record.expires_at);
      if (!Number.isNaN(expiresMs) && Date.now() >= expiresMs) {
        return jsonResponse(403, { valid: false, error: "Key has expired" });
      }
    }

    return jsonResponse(200, {
      valid: true,
      label: record.label || null,
      discord_user_id: record.discord_user_id || null,
      expires_at: record.expires_at || null,
    });
  } catch (err) {
    console.error("verify-key error:", err);
    return jsonResponse(500, {
      valid: false,
      error: "Verification backend error",
      details: err instanceof Error ? err.message : String(err),
    });
  }
};
