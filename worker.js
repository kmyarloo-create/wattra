const DEFAULT_PASS_HASH = "aa5d7f1f6696792df8cfbc37f10e7615078af7265acd20f847ba52ec7c263362";

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

function jsonRes(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

async function isAuthed(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token || !env.CMS_KV) return false;
  const val = await env.CMS_KV.get("session:" + token);
  return val === "ok";
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/api/public" && request.method === "GET") {
      if (!env.CMS_KV) return jsonRes({ empty: true });
      const raw = await env.CMS_KV.get("public_state");
      if (!raw) return jsonRes({ empty: true });
      return new Response(raw, {
        headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
      });
    }

    if (path === "/api/inquiry" && request.method === "POST") {
      try {
        const body = await request.json();
        if (!env.CMS_KV) return jsonRes({ ok: false, error: "kv_unavailable" }, 503);
        const existingRaw = await env.CMS_KV.get("requests_list");
        const list = existingRaw ? JSON.parse(existingRaw) : [];
        const entry = {
          id: body.id || ("REQ-" + (100 + list.length + 1)),
          date: body.date || new Date().toLocaleDateString("fa-IR"),
          name: String(body.name || "").slice(0, 140),
          phone: String(body.phone || "").slice(0, 40),
          address: String(body.address || "").slice(0, 240),
          subject: String(body.subject || "").slice(0, 200),
          note: String(body.note || "").slice(0, 2000),
          status: "جدید - ثبت‌شده از سایت",
          items: Array.isArray(body.items) ? body.items.slice(0, 50) : []
        };
        list.unshift(entry);
        await env.CMS_KV.put("requests_list", JSON.stringify(list));
        return jsonRes({ ok: true, id: entry.id });
      } catch (e) {
        return jsonRes({ ok: false, error: "invalid_json" }, 400);
      }
    }

    if (path === "/api/admin/login" && request.method === "POST") {
      try {
        const { password } = await request.json();
        const inputHash = await sha256Hex(String(password || ""));
        const storedHash = (env.CMS_KV && await env.CMS_KV.get("admin_pass_hash")) || DEFAULT_PASS_HASH;
        if (inputHash !== storedHash) {
          return jsonRes({ ok: false, error: "invalid_password" }, 401);
        }
        const bytes = new Uint8Array(24);
        crypto.getRandomValues(bytes);
        const token = Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("");
        if (env.CMS_KV) {
          await env.CMS_KV.put("session:" + token, "ok", { expirationTtl: 86400 });
        }
        return jsonRes({ ok: true, token });
      } catch (e) {
        return jsonRes({ ok: false }, 400);
      }
    }

    if (path === "/api/admin/data" && request.method === "GET") {
      if (!(await isAuthed(request, env))) return jsonRes({ ok: false }, 401);
      const [pubRaw, reqRaw, archRaw] = await Promise.all([
        env.CMS_KV.get("public_state"),
        env.CMS_KV.get("requests_list"),
        env.CMS_KV.get("archives_list")
      ]);
      return jsonRes({
        ok: true,
        publicState: pubRaw ? JSON.parse(pubRaw) : null,
        requests: reqRaw ? JSON.parse(reqRaw) : null,
        archives: archRaw ? JSON.parse(archRaw) : []
      });
    }

    if (path === "/api/admin/save" && request.method === "POST") {
      if (!(await isAuthed(request, env))) return jsonRes({ ok: false }, 401);
      try {
        const body = await request.json();
        const tasks = [];
        if (body.publicState) tasks.push(env.CMS_KV.put("public_state", JSON.stringify(body.publicState)));
        if (Array.isArray(body.requests)) tasks.push(env.CMS_KV.put("requests_list", JSON.stringify(body.requests)));
        if (Array.isArray(body.archives)) tasks.push(env.CMS_KV.put("archives_list", JSON.stringify(body.archives)));
        await Promise.all(tasks);
        return jsonRes({ ok: true });
      } catch (e) {
        return jsonRes({ ok: false, error: "save_failed" }, 400);
      }
    }

    if (path === "/api/admin/password" && request.method === "POST") {
      if (!(await isAuthed(request, env))) return jsonRes({ ok: false }, 401);
      try {
        const { currentPassword, newPassword } = await request.json();
        const curHash = await sha256Hex(String(currentPassword || ""));
        const storedHash = (await env.CMS_KV.get("admin_pass_hash")) || DEFAULT_PASS_HASH;
        if (curHash !== storedHash) return jsonRes({ ok: false, error: "wrong_current" }, 403);
        if (!newPassword || String(newPassword).length < 6) return jsonRes({ ok: false, error: "too_short" }, 400);
        const newHash = await sha256Hex(String(newPassword));
        await env.CMS_KV.put("admin_pass_hash", newHash);
        return jsonRes({ ok: true });
      } catch (e) {
        return jsonRes({ ok: false }, 400);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
