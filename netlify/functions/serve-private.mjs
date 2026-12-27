import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createClient } from "@supabase/supabase-js";

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

const PRIVATE_DIR = path.resolve(process.cwd(), "private");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".svg": "image/svg+xml",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".otf": "font/otf",
};

function parseCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

export default async (req, context) => {
  const token = parseCookie(req.headers.get("cookie"), "site_session");
  if (!token || !token.includes(".")) {
    return new Response("Unauthorized", { status: 401 });
  }

  const [payloadB64, sig] = token.split(".");
  const expectedSig = crypto
    .createHmac("sha256", process.env.SESSION_SECRET)
    .update(payloadB64)
    .digest("base64url");

  if (
    sig.length !== expectedSig.length ||
    !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig))
  ) {
    return new Response("Invalid session", { status: 401 });
  }

  const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
  if (payload.exp <= Math.floor(Date.now() / 1000)) {
    return new Response("Session expired", { status: 401 });
  }

  const ip = req.headers.get("x-nf-client-connection-ip") || context.ip || "0.0.0.0";
  const currentIpHmac = crypto
    .createHmac("sha256", process.env.AUTH_PEPPER)
    .update(ip.trim())
    .digest("hex");

  if (currentIpHmac !== payload.ipHash) {
    return new Response("IP mismatch", { status: 403 });
  }

  const { data: banned } = await supabase
    .from("ip_blacklist")
    .select("ip_hash")
    .eq("ip_hash", currentIpHmac)
    .maybeSingle();

  if (banned) {
    return new Response("IP blacklisted", { status: 403 });
  }

  const url = new URL(req.url);
  let relPath = (url.searchParams.get("path") || "index.html").replace(/^\/+/, "");
  if (!relPath || relPath.endsWith("/")) relPath += "index.html";

  const fullPath = path.resolve(PRIVATE_DIR, relPath);
  if (!fullPath.startsWith(PRIVATE_DIR + path.sep) && fullPath !== PRIVATE_DIR) {
    return new Response("Forbidden", { status: 403 });
  }

  if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
    return new Response("Not Found", { status: 404 });
  }

  const ext = path.extname(fullPath).toLowerCase();
  const data = fs.readFileSync(fullPath);

  return new Response(data, {
    status: 200,
    headers: {
      "Content-Type": MIME[ext] || "application/octet-stream",
      "Cache-Control": "private, no-store",
    },
  });
};