import crypto from "node:crypto";

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
};

function hmacSha256Hex(value, secret) {
  return crypto.createHmac("sha256", secret).update(String(value)).digest("hex");
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function getClientIp(headers = {}) {
  const lower = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])
  );
  const nfIp = lower["x-nf-client-connection-ip"];
  if (nfIp) return String(nfIp).trim();

  const forwarded = lower["x-forwarded-for"];
  if (forwarded) {
    return String(forwarded).split(",")[0].trim();
  }
  return "unknown";
}

function signSessionCookie(payloadB64, secret) {
  const sig = crypto
    .createHmac("sha256", secret)
    .update(payloadB64)
    .digest("base64url");
  return `${payloadB64}.${sig}`;
}

function buildSessionCookie(keyHash, ipHash, secret, ttlSeconds = 86400) {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const payload = JSON.stringify({ kh: keyHash, ih: ipHash, exp });
  const payloadB64 = Buffer.from(payload, "utf8").toString("base64url");
  const signed = signSessionCookie(payloadB64, secret);

  return `nexus_session=${signed}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${ttlSeconds}`;
}

async function supabaseRequest(path, { method = "GET", body, serviceRoleKey }) {
  const supabaseUrl = process.env.SUPABASE_URL;
  const res = await fetch(`${supabaseUrl}/rest/v1/${path}`, {
    method,
    headers: {
      apikey: serviceRoleKey,
      Authorization: `Bearer ${serviceRoleKey}`,
      "Content-Type": "application/json",
      ...(method === "PATCH" ? { Prefer: "return=minimal" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  return res;
}

export async function handler(event) {
  if (event.httpMethod !== "POST") {
    return {
      statusCode: 405,
      headers: JSON_HEADERS,
      body: JSON.stringify({ error: "Method not allowed" }),
    };
  }

  const supabaseUrl = process.env.SUPABASE_URL;
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const pepper = process.env.AUTH_PEPPER;
  const sessionSecret = process.env.SESSION_SECRET || pepper;

  if (!supabaseUrl || !serviceRoleKey || !pepper || !sessionSecret) {
    return {
      statusCode: 500,
      headers: JSON_HEADERS,
      body: JSON.stringify({ error: "Server auth configuration missing" }),
    };
  }

  let rawKey = "";
  try {
    const parsed = JSON.parse(event.body || "{}");
    rawKey = String(parsed.key || "").trim();
  } catch {
    return {
      statusCode: 400,
      headers: JSON_HEADERS,
      body: JSON.stringify({ error: "Invalid JSON payload" }),
    };
  }

  if (!rawKey) {
    return {
      statusCode: 400,
      headers: JSON_HEADERS,
      body: JSON.stringify({ error: "Key is required" }),
    };
  }

  const keyHash = hmacSha256Hex(rawKey, pepper);
  const clientIp = getClientIp(event.headers);
  const ipHash = hmacSha256Hex(clientIp, pepper);

  // 1. Provera blacklist tabele
  const blackRes = await supabaseRequest(
    `blacklisted_keys?key_hash=eq.${encodeURIComponent(keyHash)}&select=key_hash&limit=1`,
    { serviceRoleKey }
  );
  if (!blackRes.ok) {
    return {
      statusCode: 502,
      headers: JSON_HEADERS,
      body: JSON.stringify({ error: "Database error checking blacklist" }),
    };
  }
  const blacklisted = await blackRes.json();
  if (Array.isArray(blacklisted) && blacklisted.length > 0) {
    return {
      statusCode: 403,
      headers: JSON_HEADERS,
      body: JSON.stringify({ error: "Key is blacklisted" }),
    };
  }

  // 2. Dohvatanje ključa iz access_keys
  const keyRes = await supabaseRequest(
    `access_keys?key_hash=eq.${encodeURIComponent(keyHash)}&select=key_hash,expires_at,bound_ip_hash,is_active&limit=1`,
    { serviceRoleKey }
  );
  if (!keyRes.ok) {
    return {
      statusCode: 502,
      headers: JSON_HEADERS,
      body: JSON.stringify({ error: "Database error checking key" }),
    };
  }

  const rows = await keyRes.json();
  const keyRow = Array.isArray(rows) ? rows[0] : null;

  if (!keyRow || keyRow.is_active === false) {
    return {
      statusCode: 401,
      headers: JSON_HEADERS,
      body: JSON.stringify({ error: "Invalid key" }),
    };
  }

  // 3. Provera isteka
  if (keyRow.expires_at && new Date(keyRow.expires_at).getTime() <= Date.now()) {
    return {
      statusCode: 403,
      headers: JSON_HEADERS,
      body: JSON.stringify({ error: "Key has expired" }),
    };
  }

  // 4. Zaključavanje na prvi IP (HWID/IP lock)
  if (!keyRow.bound_ip_hash) {
    const patchRes = await supabaseRequest(
      `access_keys?key_hash=eq.${encodeURIComponent(keyHash)}&bound_ip_hash=is.null`,
      {
        method: "PATCH",
        serviceRoleKey,
        body: {
          bound_ip_hash: ipHash,
          bound_at: new Date().toISOString(),
          last_used_at: new Date().toISOString(),
        },
      }
    );
    if (!patchRes.ok) {
      return {
        statusCode: 502,
        headers: JSON_HEADERS,
        body: JSON.stringify({ error: "Failed to bind key" }),
      };
    }
  } else {
    if (!timingSafeEqualHex(keyRow.bound_ip_hash, ipHash)) {
      return {
        statusCode: 403,
        headers: JSON_HEADERS,
        body: JSON.stringify({ error: "Key is already locked to another IP/device" }),
      };
    }

    await supabaseRequest(
      `access_keys?key_hash=eq.${encodeURIComponent(keyHash)}`,
      {
        method: "PATCH",
        serviceRoleKey,
        body: { last_used_at: new Date().toISOString() },
      }
    );
  }

  // 5. Postavljanje HttpOnly cookie-ja
  const cookie = buildSessionCookie(keyHash, ipHash, sessionSecret);

  return {
    statusCode: 200,
    headers: {
      ...JSON_HEADERS,
      "Set-Cookie": cookie,
    },
    body: JSON.stringify({ ok: true, redirect: "/app" }),
  };
}
