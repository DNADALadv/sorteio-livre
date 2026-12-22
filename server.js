// Sorteio Livre — servidor de login (Login do Facebook para Empresas → conta profissional do Instagram), sem dependências.
// Variáveis de ambiente:
//   IG_APP_ID      — "ID do app" (painel Meta → Configurações do app → Básico)
//   IG_APP_SECRET  — "Chave secreta do app" (mesma tela)
//   FB_CONFIG_ID   — opcional; ID da configuração do Login do Facebook para Empresas (se faltar, usa escopos)
//   BASE_URL       — opcional; no Render usa RENDER_EXTERNAL_URL automaticamente
//   SESSION_SECRET — opcional; se faltar, deriva do IG_APP_SECRET
"use strict";
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const PORT = process.env.PORT || 3000;
const APP_ID = process.env.IG_APP_ID || "";
const APP_SECRET = process.env.IG_APP_SECRET || "";
const BASE_URL = (process.env.BASE_URL || process.env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`).replace(/\/$/, "");
const REDIRECT_URI = BASE_URL + "/auth/callback";
const SECURE = BASE_URL.startsWith("https://");
const KEY = crypto.createHash("sha256").update("sorteio-livre-session:" + (process.env.SESSION_SECRET || APP_SECRET || "dev-only")).digest();
const CONFIG_ID = process.env.FB_CONFIG_ID || "";
const GV = "v21.0";
const GRAPH = "https://graph.facebook.com/" + GV;
const SCOPES = "instagram_basic,instagram_manage_comments,pages_show_list,pages_read_engagement,business_management";
const IG_FIELDS = "id,username,name,profile_picture_url,followers_count,media_count";
const INDEX = path.join(__dirname, "index.html");

/* ---------- sessão criptografada em cookie (AES-256-GCM) ---------- */
function seal(obj){
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", KEY, iv);
  const data = Buffer.concat([c.update(JSON.stringify(obj), "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), data]).toString("base64url");
}
function unseal(s){
  try {
    const b = Buffer.from(s, "base64url");
    const d = crypto.createDecipheriv("aes-256-gcm", KEY, b.subarray(0, 12));
    d.setAuthTag(b.subarray(12, 28));
    const o = JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8"));
    return o.exp && o.exp < Date.now() ? null : o;
  } catch { return null; }
}
function cookies(req){
  const out = {};
  (req.headers.cookie || "").split(";").forEach(p => { const i = p.indexOf("="); if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
  return out;
}
function setCookie(name, value, maxAgeSec){
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${SECURE ? "; Secure" : ""}`;
}
const session = req => unseal(cookies(req).sl_sess || "");

/* ---------- utilidades ---------- */
function send(res, status, body, headers = {}){
  const isObj = typeof body === "object" && !Buffer.isBuffer(body);
  res.writeHead(status, { "Content-Type": isObj ? "application/json; charset=utf-8" : "text/plain; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(isObj ? JSON.stringify(body) : body);
}
const redirect = (res, to, extra = {}) => { res.writeHead(302, { Location: to, "Cache-Control": "no-store", ...extra }); res.end(); };

// troca links de paginação absolutos (com token) por links do proxy, sem token
function rewritePaging(o){
  if (Array.isArray(o)) return o.map(rewritePaging);
  if (o && typeof o === "object"){
    for (const k of Object.keys(o)){
      if ((k === "next" || k === "previous") && typeof o[k] === "string" && o[k].startsWith("https://graph.facebook.com/")){
        const u = new URL(o[k]); u.searchParams.delete("access_token");
        o[k] = "/api/ig" + u.pathname.replace(/^\/v\d+\.\d+/, "") + (u.search || "");
      } else o[k] = rewritePaging(o[k]);
    }
  }
  return o;
}

// contas profissionais do Instagram ligadas às Páginas liberadas no login
async function findIgAccounts(token){
  const r = await fetch(`${GRAPH}/me/accounts?fields=name,instagram_business_account{${IG_FIELDS}}&limit=100&access_token=${encodeURIComponent(token)}`);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error(j.error?.message || "Não consegui ler suas Páginas.");
  return (j.data || []).map(pg => pg.instagram_business_account).filter(Boolean);
}

/* ---------- rotas ---------- */
async function handle(req, res){
  const url = new URL(req.url, BASE_URL);
  const p = url.pathname;

  if (req.method === "GET" && (p === "/" || p === "/index.html")){
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" });
    return fs.createReadStream(INDEX).pipe(res);
  }
  if (p === "/healthz") return send(res, 200, "ok");
  if (p === "/privacidade") return send(res, 200,
    "Sorteio Livre — Política de privacidade\n\nUsamos o login da Meta (Facebook) apenas para ler os comentários dos posts da sua conta profissional do Instagram quando você pede um sorteio. " +
    "Não guardamos comentários nem dados em banco de dados: o token fica criptografado num cookie do seu navegador e some ao clicar em Sair ou em 60 dias. " +
    "Para excluir seus dados, clique em Sair ou remova o app em Facebook → Configurações → Integrações comerciais.");
  if (p === "/exclusao-de-dados") return send(res, 200,
    "Sorteio Livre — Exclusão de dados\n\nNão armazenamos dados seus em servidor. Para apagar tudo: clique em Sair no site (o cookie da sessão é apagado) " +
    "e remova o app \"Sorteio Livre\" em Facebook → Configurações e privacidade → Configurações → Integrações comerciais.");

  if (p === "/auth/login"){
    if (!APP_ID || !APP_SECRET) return send(res, 500, "Servidor sem IG_APP_ID / IG_APP_SECRET configurados.");
    const state = crypto.randomBytes(16).toString("hex");
    const q = new URLSearchParams({ client_id: APP_ID, redirect_uri: REDIRECT_URI, response_type: "code", state });
    if (CONFIG_ID) q.set("config_id", CONFIG_ID); else q.set("scope", SCOPES);
    return redirect(res, `https://www.facebook.com/${GV}/dialog/oauth?` + q, { "Set-Cookie": setCookie("sl_state", state, 600) });
  }

  if (p === "/auth/callback"){
    const back = msg => redirect(res, "/?login_error=" + encodeURIComponent(msg), { "Set-Cookie": setCookie("sl_state", "", 0) });
    if (url.searchParams.get("error")) return back(url.searchParams.get("error_description") || "Login cancelado.");
    const code = (url.searchParams.get("code") || "").replace(/#_$/, "");
    const state = url.searchParams.get("state");
    if (!code || !state || state !== cookies(req).sl_state) return back("Sessão de login expirada. Tente de novo.");
    try {
      const q1 = new URLSearchParams({ client_id: APP_ID, client_secret: APP_SECRET, redirect_uri: REDIRECT_URI, code });
      const r1 = await fetch(`${GRAPH}/oauth/access_token?${q1}`);
      const j1 = await r1.json();
      if (!r1.ok || !j1.access_token) throw new Error(j1.error?.message || "Falha ao trocar o código.");
      // token de longa duração (~60 dias)
      const q2 = new URLSearchParams({ grant_type: "fb_exchange_token", client_id: APP_ID, client_secret: APP_SECRET, fb_exchange_token: j1.access_token });
      const r2 = await fetch(`${GRAPH}/oauth/access_token?${q2}`);
      const j2 = await r2.json().catch(() => ({}));
      const token = j2.access_token || j1.access_token;
      const ttl = (j2.expires_in || j1.expires_in || 3600) * 1000;
      const ig = await findIgAccounts(token);
      if (!ig.length) throw new Error("Nenhuma conta profissional do Instagram ligada a uma Página do Facebook foi liberada. Entre de novo e marque a Página e a conta do Instagram.");
      const sess = seal({ t: token, ig: ig.map(a => a.id), exp: Date.now() + ttl });
      res.writeHead(302, { Location: "/?login=ok", "Cache-Control": "no-store", "Set-Cookie": [setCookie("sl_sess", sess, Math.floor(ttl / 1000)), setCookie("sl_state", "", 0)] });
      return res.end();
    } catch (e){ return back(e.message); }
  }

  if (p === "/auth/me"){
    const s = session(req);
    const configured = !!(APP_ID && APP_SECRET);
    if (!s) return send(res, 200, { server: true, configured, loggedIn: false });
    try {
      const ig = await findIgAccounts(s.t);
      if (!ig.length) return send(res, 200, { server: true, configured, loggedIn: false, expired: true }, { "Set-Cookie": setCookie("sl_sess", "", 0) });
      return send(res, 200, { server: true, configured, loggedIn: true, user: ig[0], accounts: ig });
    } catch (e){ return send(res, 502, { server: true, configured, loggedIn: false, error: e.message }); }
  }

  if (p === "/auth/logout"){
    return redirect(res, "/", { "Set-Cookie": setCookie("sl_sess", "", 0) });
  }

  // Proxy só-leitura para a Graph API, usando o token da sessão
  if (p.startsWith("/api/ig/")){
    if (req.method !== "GET") return send(res, 405, { error: { message: "Somente leitura." } });
    const s = session(req);
    if (!s) return send(res, 401, { error: { message: "Faça login com o Instagram." } });
    const sub = p.slice("/api/ig/".length);
    // libera apenas: {id}, {id}/media, {id}/comments, {id}/replies (IDs de conta só as do próprio login)
    const m = /^(\d+)(\/(media|comments|replies))?$/.exec(sub);
    if (!m) return send(res, 400, { error: { message: "Caminho não permitido." } });
    if (m[3] === "media" && !(s.ig || []).includes(m[1])) return send(res, 403, { error: { message: "Conta não autorizada." } });
    const q = new URLSearchParams(url.search); q.delete("access_token"); q.set("access_token", s.t);
    try {
      const r = await fetch(`${GRAPH}/${sub}?${q}`);
      const j = await r.json().catch(() => ({ error: { message: "Resposta inválida do Instagram." } }));
      return send(res, r.status, rewritePaging(j));
    } catch (e){ return send(res, 502, { error: { message: e.message } }); }
  }

  send(res, 404, "Não encontrado");
}

http.createServer((req, res) => handle(req, res).catch(e => send(res, 500, String(e && e.message || e))))
  .listen(PORT, () => console.log(`Sorteio Livre em ${BASE_URL} (porta ${PORT}) — login ${APP_ID ? "configurado" + (CONFIG_ID ? " (config " + CONFIG_ID + ")" : " (escopos)") : "SEM IG_APP_ID/IG_APP_SECRET"}`));
