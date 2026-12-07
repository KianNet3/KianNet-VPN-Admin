const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), { status, headers: { ...JSON_HEADERS, ...extra } });
}
function nowSeconds() { return Math.floor(Date.now() / 1000); }
function dayKey(env) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: env.TIME_ZONE || "Asia/Tehran",
    year: "numeric", month: "2-digit", day: "2-digit"
  }).formatToParts(new Date());
  const p = Object.fromEntries(parts.map(x => [x.type, x.value]));
  return p.year + "-" + p.month + "-" + p.day;
}
function validId(id) { return typeof id === "string" && /^KN-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{8}$/.test(id); }
function validSecret(secret) { return typeof secret === "string" && /^[A-Fa-f0-9]{64}$/.test(secret); }
async function secretHash(secret) {
  const bytes = new TextEncoder().encode(secret.toLowerCase());
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}
async function sameSecret(expectedHash, suppliedSecret) {
  if (!expectedHash || !validSecret(suppliedSecret)) return false;
  const actual = await secretHash(suppliedSecret);
  let diff = 0;
  for (let i = 0; i < 64; i++) diff |= actual.charCodeAt(i) ^ String(expectedHash).charCodeAt(i);
  return diff === 0;
}
function cors(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = [env.APP_ORIGIN, "https://kiannet3.github.io"].filter(Boolean);
  return {
    "access-control-allow-origin": allowed.includes(origin) ? origin : "null",
    "access-control-allow-methods": "GET,POST,OPTIONS",
    "access-control-allow-headers": "content-type,authorization",
    "vary": "Origin"
  };
}
async function readBody(request) {
  try { return await request.json(); } catch { return null; }
}
async function getDevice(env, id) {
  return env.DB.prepare("SELECT * FROM devices WHERE device_id = ?").bind(id).first();
}
async function touchDay(env, device, now) {
  const today = dayKey(env);
  if (device.day_key !== today) {
    await env.DB.prepare(
      "UPDATE devices SET day_key = ?, used_seconds = 0, session_id = NULL, session_started_at = NULL, last_heartbeat_at = NULL WHERE device_id = ?"
    ).bind(today, device.device_id).run();
    return { ...device, day_key: today, used_seconds: 0, session_id: null, session_started_at: null, last_heartbeat_at: null };
  }
  return device;
}
function limits(env) {
  const total = Math.max(120, Math.min(86400, Number(env.DAILY_QUOTA_SECONDS || 4200)));
  const first = Math.max(60, Math.min(total - 60, Number(env.FIRST_SESSION_SECONDS || 2400)));
  return { total, first };
}
function snapshot(device, env) {
  const { total, first } = limits(env);
  const used = Math.max(0, Math.min(total, Number(device.used_seconds || 0)));
  return {
    deviceId: device.device_id,
    disabled: !!device.disabled,
    dailyLimitSeconds: total,
    firstSessionLimitSeconds: first,
    usedSeconds: used,
    remainingSeconds: Math.max(0, total - used),
    nextSessionLimitSeconds: used < first ? first : total,
    dayKey: device.day_key,
    active: !!device.session_id
  };
}
async function authenticateAdmin(request, env) {
  const expected = env.ADMIN_TOKEN;
  const got = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  return !!expected && got.length > 0 && got === expected;
}
export default {
  async fetch(request, env) {
    const headers = cors(request, env);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
    const url = new URL(request.url);
    const now = nowSeconds();

    if (url.pathname.startsWith("/v1/")) {
      if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405, headers);
      const body = await readBody(request);
      if (!body || !validId(body.deviceId) || !validSecret(body.deviceSecret)) return json({ error: "invalid_device_credentials" }, 400, headers);
      let device = await getDevice(env, body.deviceId);
      if (!device && url.pathname === "/v1/register") {
        await env.DB.prepare(
          "INSERT OR IGNORE INTO devices (device_id, device_secret_hash, created_at, last_seen_at, day_key, used_seconds) VALUES (?, ?, ?, ?, ?, 0)"
        ).bind(body.deviceId, await secretHash(body.deviceSecret), now, now, dayKey(env)).run();
        device = await getDevice(env, body.deviceId);
      }
      if (!device) return json({ error: "device_not_registered" }, 404, headers);
      if (!(await sameSecret(device.device_secret_hash, body.deviceSecret))) return json({ error: "device_auth_failed" }, 403, headers);
      device = await touchDay(env, device, now);
      if (device.disabled) return json({ error: "device_blocked" }, 403, headers);
      await env.DB.prepare("UPDATE devices SET last_seen_at = ? WHERE device_id = ?").bind(now, body.deviceId).run();

      if (url.pathname === "/v1/register" || url.pathname === "/v1/status") {
        return json({ ok: true, quota: snapshot(device, env) }, 200, headers);
      }
      if (url.pathname === "/v1/start") {
        if (device.session_id && now - Number(device.last_heartbeat_at || now) > 45) {
          const staleCharge = Math.max(0, Math.min(30, now - Number(device.last_heartbeat_at || now)));
          await env.DB.prepare(
            "UPDATE devices SET used_seconds = MIN(used_seconds + ?, ?), session_id = NULL, session_started_at = NULL, last_heartbeat_at = NULL WHERE device_id = ? AND session_id = ?"
          ).bind(staleCharge, limits(env).total, body.deviceId, device.session_id).run();
          device = await getDevice(env, body.deviceId);
        }
        if (device.session_id) return json({ error: "session_already_active", quota: snapshot(device, env) }, 409, headers);
        const { total, first } = limits(env);
        if (device.used_seconds >= total) return json({ error: "quota_exhausted", quota: snapshot(device, env) }, 429, headers);
        const sessionId = crypto.randomUUID();
        const started = await env.DB.prepare(
          "UPDATE devices SET session_id = ?, session_started_at = ?, last_heartbeat_at = ? WHERE device_id = ? AND session_id IS NULL AND disabled = 0 AND used_seconds < ?"
        ).bind(sessionId, now, now, body.deviceId, total).run();
        if (!started.meta.changes) return json({ error: "start_conflict" }, 409, headers);
        const fresh = await getDevice(env, body.deviceId);
        return json({ ok: true, sessionId, sessionLimitSeconds: device.used_seconds < first ? first : total, quota: snapshot(fresh, env) }, 200, headers);
      }
      if (url.pathname === "/v1/heartbeat" || url.pathname === "/v1/stop") {
        if (!device.session_id || body.sessionId !== device.session_id) return json({ error: "invalid_session" }, 409, headers);
        const { total, first } = limits(env);
        const cap = Math.max(10, Math.min(30, Number(env.HEARTBEAT_SECONDS || 15) * 2));
        const elapsed = Math.max(0, Math.min(cap, now - Number(device.last_heartbeat_at || now)));
        const used = Math.min(total, Number(device.used_seconds || 0) + elapsed);
        const shouldEnd = url.pathname === "/v1/stop" || used >= (Number(device.used_seconds || 0) < first ? first : total);
        if (shouldEnd) {
          await env.DB.prepare(
            "UPDATE devices SET used_seconds = ?, session_id = NULL, session_started_at = NULL, last_heartbeat_at = NULL WHERE device_id = ? AND session_id = ?"
          ).bind(used, body.deviceId, body.sessionId).run();
        } else {
          await env.DB.prepare(
            "UPDATE devices SET used_seconds = ?, last_heartbeat_at = ? WHERE device_id = ? AND session_id = ?"
          ).bind(used, now, body.deviceId, body.sessionId).run();
        }
        const fresh = await getDevice(env, body.deviceId);
        return json({ ok: true, sessionEnded: shouldEnd, quota: snapshot(fresh, env) }, 200, headers);
      }
      return json({ error: "not_found" }, 404, headers);
    }

    if (url.pathname.startsWith("/admin/")) {
      if (!(await authenticateAdmin(request, env))) return json({ error: "unauthorized" }, 401, headers);
      if (request.method === "GET" && url.pathname === "/admin/devices") {
        const rows = await env.DB.prepare(
          "SELECT device_id, created_at, last_seen_at, disabled, day_key, used_seconds, session_id FROM devices ORDER BY last_seen_at DESC LIMIT 500"
        ).all();
        return json({ ok: true, devices: rows.results || [] }, 200, headers);
      }
      if (request.method === "POST" && url.pathname === "/admin/device") {
        const body = await readBody(request);
        if (!body || !validId(body.deviceId) || typeof body.disabled !== "boolean") {
          return json({ error: "invalid_request" }, 400, headers);
        }
        await env.DB.prepare("UPDATE devices SET disabled = ? WHERE device_id = ?")
          .bind(body.disabled ? 1 : 0, body.deviceId).run();
        return json({ ok: true }, 200, headers);
      }
    }
    return json({ error: "not_found" }, 404, headers);
  }
};
