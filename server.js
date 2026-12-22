// Sorteio Livre — servidor de login (Login do Facebook para Empresas → conta profissional do Instagram), sem dependências.
// Variáveis de ambiente:
//   IG_APP_ID      — "ID do app" (painel Meta → Configurações do app → Básico)
//   IG_APP_SECRET  — "Chave secreta do app" (mesma tela)
//   APIFY_TOKEN    — opcional; liga a busca só pelo link (Instagram e TikTok) via Apify
//   MAX_COMMENTS   — opcional; máximo de comentários por busca (padrão 3000)
//   LINK_PER_HOUR  — opcional; buscas por link por IP por hora (padrão 20)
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
const APIFY = process.env.APIFY_TOKEN || "";
const MAX_COMMENTS = Math.max(50, parseInt(process.env.MAX_COMMENTS) || 3000);
const LINK_PER_HOUR = Math.max(1, parseInt(process.env.LINK_PER_HOUR) || 20);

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


/* ---------- busca só pelo link (Apify) ---------- */
function parseLink(raw){
  let u; try { u = new URL(String(raw).trim()); } catch { return null; }
  const host = u.hostname.replace(/^www\.|^m\./, "");
  if (host === "instagram.com"){
    const m = /^\/(?:[A-Za-z0-9._]+\/)?(p|reel|reels|tv)\/([A-Za-z0-9_-]+)/.exec(u.pathname);
    if (!m) return null;
    const kind = m[1] === "p" ? "p" : m[1] === "tv" ? "tv" : "reel";
    return { platform: "instagram", url: `https://www.instagram.com/${kind}/${m[2]}/`, key: "ig:" + m[2] };
  }
  if (host === "tiktok.com" || host.endsWith(".tiktok.com")){
    const m = /^\/@([^/]+)\/(video|photo)\/(\d+)/.exec(u.pathname);
    if (m) return { platform: "tiktok", url: `https://www.tiktok.com/@${m[1]}/${m[2]}/${m[3]}`, key: "tt:" + m[3], owner: m[1] };
    if (/^(vm|vt)\.tiktok\.com$/.test(host) || /^\/t\//.test(u.pathname)) return { platform: "tiktok", url: u.origin + u.pathname, key: "tt:" + u.pathname, short: true };
  }
  if (host === "youtube.com" || host === "music.youtube.com" || host === "youtu.be"){
    let id = host === "youtu.be" ? u.pathname.slice(1).split("/")[0] : u.searchParams.get("v");
    if (!id){ const m = /^\/(shorts|live|embed)\/([A-Za-z0-9_-]{6,})/.exec(u.pathname); if (m) id = m[2]; }
    if (id && /^[A-Za-z0-9_-]{6,}$/.test(id)) return { platform: "youtube", url: "https://www.youtube.com/watch?v=" + id, key: "yt:" + id };
    return null;
  }
  if (host === "facebook.com" || host.endsWith(".facebook.com") || host === "fb.watch" || host === "fb.com"){
    if (u.pathname.length < 2) return null;
    const keep = new URLSearchParams(); ["story_fbid", "id", "v", "fbid"].forEach(k => u.searchParams.get(k) && keep.set(k, u.searchParams.get(k)));
    const clean = "https://www.facebook.com" + (host === "fb.watch" ? "" : "") + u.pathname + (keep.toString() ? "?" + keep : "");
    return { platform: "facebook", url: host === "fb.watch" ? u.href : clean, key: "fb:" + (host === "fb.watch" ? u.pathname : u.pathname + "?" + keep) };
  }
  return null;
}
async function apifyRun(actor, input){
  const r = await fetch(`${process.env.APIFY_BASE || "https://api.apify.com"}/v2/acts/${actor}/run-sync-get-dataset-items?token=${encodeURIComponent(APIFY)}&timeout=280`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input), signal: AbortSignal.timeout(295000),
  });
  const j = await r.json().catch(() => null);
  if (!r.ok || !Array.isArray(j)) throw new Error((j && j.error && j.error.message) || `Serviço de leitura respondeu ${r.status}.`);
  return j;
}
const pick = (...v) => v.find(x => x != null && x !== "");
const slug = t => String(t || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, ".").replace(/^\.+|\.+$/g, "").slice(0, 40);
function fbUser(it){
  const url = it.profileUrl || (it.author && it.author.url) || "";
  const m = /facebook\.com\/(?!profile\.php)([A-Za-z0-9.]{3,})/.exec(url);
  if (m && !/^\d+$/.test(m[1])) return m[1].toLowerCase();
  const id = (/[?&]id=(\d+)/.exec(url) || [])[1] || (m && m[1]);
  const n = slug(it.profileName || (it.author && it.author.name));
  return n ? (id ? n + "." + id.slice(-4) : n) : (id ? "fb." + id : null);
}
// acha a foto de perfil em qualquer formato de leitor
const AV_KEY = /^(profile_?pic(_?url)?(_?hd)?|profilePic(Url)?(HD)?|ownerProfilePicUrl|profilePicture(Url)?|profileImage(Url)?|avatar(Url|Thumb|Medium|Larger|_thumb|_medium)?|authorThumbnail|authorProfileImageUrl|authorAvatar|authorProfilePicture)$/i;
function findAvatar(it){
  for (const o of [it, it.owner, it.user, it.author, it.from, it.profile]){
    if (!o || typeof o !== "object") continue;
    for (const k of Object.keys(o)){
      if (!AV_KEY.test(k)) continue;
      let v = o[k];
      if (v && typeof v === "object") v = v.url || (Array.isArray(v.url_list) && v.url_list[0]) || (Array.isArray(v) && (v[0]?.url || v[0])) || v.uri;
      if (typeof v === "string" && /^https?:\/\//.test(v)) return v;
    }
  }
  return undefined;
}
function toComment(it){
  if (!it || it.ok === false || it.error) return null;
  if (it.profileName || it.profileUrl || it.facebookUrl){ const u = fbUser(it); return u ? { username: u, name: it.profileName || "", avatar: findAvatar(it), profile: it.profileUrl || undefined, text: String(pick(it.text, "")), id: it.commentId || it.id } : null; }
  const ytAuthor = typeof it.author === "string" ? it.author : pick(it.authorHandle, it.authorUsername, it.channelHandle);
  const username = pick(ytAuthor && String(ytAuthor).replace(/^@/, ""), it.ownerUsername, it.owner && it.owner.username, it.author && it.author.username, it.user && it.user.username, it.uniqueId, it.user && (it.user.uniqueId || it.user.username), it.author && (it.author.uniqueId || it.author.username), it.username);
  const text = pick(it.text, it.comment, it.content, "");
  const name = pick(it.ownerFullName, it.owner && it.owner.full_name, it.user && it.user.nickname, it.authorName, it.author && it.author.nickname);
  return username ? { username: String(username), name: name && String(name) !== String(username) ? String(name) : undefined, avatar: findAvatar(it), text: String(text), id: pick(it.id, it.pk, it.commentId), ts: pick(it.timestamp, it.createdAt) } : null;
}
// tira linhas repetidas (mesmo id de comentário)
function dedupe(list){ const seen = new Set(); return list.filter(c => { const k = c.id || (c.username + "\u0000" + c.text + "\u0000" + (c.ts || "")); if (seen.has(k)) return false; seen.add(k); return true; }).map(({ id, ts, ...c }) => c); }
function flatten(items){
  const out = [];
  for (const it of items){
    if (!it || it.error) continue;
    const c = toComment(it); if (c) out.push(c);
    for (const r of [].concat(it.replies || [], it.childComments || [], it.comments || [])){ const x = toComment(r); if (x) out.push(x); }
  }
  return out;
}
// dados públicos oficiais da publicação (título, autor, capa)
async function oembed(L){
  const ep = L.platform === "youtube" ? "https://www.youtube.com/oembed?format=json&url=" : L.platform === "tiktok" ? "https://www.tiktok.com/oembed?url=" : null;
  if (!ep) return {};
  try { const r = await fetch(ep + encodeURIComponent(L.url), { signal: AbortSignal.timeout(8000) }); return r.ok ? await r.json() : {}; } catch { return {}; }
}
async function fetchByLink(L, MAX_COMMENTS){
  if (L.platform === "instagram"){
    // memo23: no plano grátis do Apify devolve TODOS os @ (o texto vem cortado); o oficial do Apify para em ~15
    const commentsP = apifyRun("memo23~apify-instagram-comments-scraper", { startUrls: [{ url: L.url }], directUrls: [L.url], maxItems: MAX_COMMENTS, resultsLimit: MAX_COMMENTS, includeNestedComments: true })
      .then(r => r.some(x => x && !x.error && toComment(x)) ? r : Promise.reject(new Error("vazio")))
      .catch(() => apifyRun("apify~instagram-comment-scraper", { directUrls: [L.url], resultsLimit: MAX_COMMENTS, includeNestedComments: true, isNewestComments: false }));
    const [comments, details] = await Promise.all([
      commentsP,
      apifyRun("apify~instagram-scraper", { directUrls: [L.url], resultsType: "details", resultsLimit: 1, addParentData: false }).catch(() => []),
    ]);
    const d = details.find(x => x && !x.error) || {};
    return {
      platform: "instagram", url: L.url,
      partialText: comments.some(x => x && x.freePlanNote),
      post: { owner: pick(d.ownerUsername, d.owner && d.owner.username), ownerName: pick(d.ownerFullName), caption: d.caption || "", thumbnail: pick(d.displayUrl, d.thumbnailUrl), commentsCount: d.commentsCount, likes: d.likesCount, timestamp: d.timestamp },
      comments: dedupe(flatten(comments)),
    };
  }
  // tenta o leitor mais barato; se não vier nada, usa o reserva
  const tryRun = async (main, backup) => {
    try { const r = await apifyRun(main[0], main[1]); if (r.some(x => toComment(x))) return r; } catch {}
    return backup ? apifyRun(backup[0], backup[1]) : [];
  };
  const oeP = oembed(L);
  if (L.platform === "tiktok"){
    const items = await tryRun(
      ["dami_studio~tiktok-comments-scraper", { videoUrls: [L.url], maxComments: MAX_COMMENTS, includeReplies: true, maxRepliesPerComment: 50, videoDetails: true }],
      ["clockworks~tiktok-comments-scraper", { postURLs: [L.url], commentsPerPost: MAX_COMMENTS, maxRepliesPerComment: 50, resultsPerPage: MAX_COMMENTS }]);
    const first = items.find(x => x && x.ok !== false && !x.error) || {};
    const vurl = first.videoUrl || first.videoWebUrl || L.url;
    const owner = L.owner || (/\/@([^/]+)\//.exec(vurl) || [])[1] || pick(first.videoAuthor, first.creator && first.creator.uniqueId);
    const oe = await oeP;
    return { platform: "tiktok", url: vurl, post: { owner: pick(oe.author_unique_id, owner), ownerName: oe.author_name, caption: pick(oe.title, first.videoDescription, first.videoText, ""), thumbnail: oe.thumbnail_url, commentsCount: pick(first.videoComments, first.videoCommentCount) }, comments: dedupe(flatten(items)) };
  }
  if (L.platform === "youtube"){
    const items = await tryRun(
      ["dami_studio~youtube-comments-scraper", { videoUrls: [L.url], maxComments: MAX_COMMENTS }],
      ["streamers~youtube-comments-scraper", { startUrls: [{ url: L.url }], maxComments: MAX_COMMENTS, sortCommentsBy: "NEWEST_FIRST" }]);
    const first = items.find(x => x && x.ok !== false && !x.error) || {};
    const oe = await oeP;
    return { platform: "youtube", url: L.url, post: { owner: pick(oe.author_name, first.channelHandle, first.channelName, first.videoAuthor), caption: pick(oe.title, first.title, first.videoTitle, ""), thumbnail: oe.thumbnail_url, commentsCount: first.commentsCount }, comments: dedupe(flatten(items)) };
  }
  // facebook
  const items = await tryRun(
    ["dami_studio~facebook-comments-scraper", { startUrls: [{ url: L.url }], resultsLimit: MAX_COMMENTS, includeNestedComments: true, maxRepliesPerComment: 100 }],
    ["apify~facebook-comments-scraper", { startUrls: [{ url: L.url }], resultsLimit: MAX_COMMENTS, includeNestedComments: true }]);
  const first = items.find(x => x && x.ok !== false && !x.error) || {};
  return { platform: "facebook", url: L.url, post: { owner: pick(first.pageName, first.postTitle), caption: pick(first.postDescription, ""), commentsCount: undefined }, comments: dedupe(flatten(items)) };
}
const linkCache = new Map(), linkHits = new Map();
function rateOk(ip){
  const now = Date.now(), arr = (linkHits.get(ip) || []).filter(t => now - t < 3600e3);
  if (arr.length >= LINK_PER_HOUR){ linkHits.set(ip, arr); return false; }
  arr.push(now); linkHits.set(ip, arr); return true;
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
  // foto de perfil: repassada pelo próprio site para poder entrar no vídeo (sem bloqueio de origem)
  if (p === "/api/avatar"){
    let u; try { u = new URL(url.searchParams.get("u") || ""); } catch { return send(res, 400, "bad"); }
    if (u.protocol !== "https:" || !/(^|\.)(cdninstagram\.com|fbcdn\.net|tiktokcdn(-[a-z]+)?\.com|ibyteimg\.com|ggpht\.com|googleusercontent\.com|ytimg\.com|fbsbx\.com)$/i.test(u.hostname)) return send(res, 403, "host");
    try {
      const r = await fetch(u, { signal: AbortSignal.timeout(8000), headers: { "User-Agent": "Mozilla/5.0" } });
      const type = r.headers.get("content-type") || "";
      if (!r.ok || !/^image\//.test(type)) return send(res, 404, "no");
      const buf = Buffer.from(await r.arrayBuffer());
      if (buf.length > 3e6) return send(res, 413, "big");
      res.writeHead(200, { "Content-Type": type, "Cache-Control": "public, max-age=86400", "Access-Control-Allow-Origin": "*" });
      return res.end(buf);
    } catch { return send(res, 502, "err"); }
  }
  if (p === "/privacidade") return send(res, 200,
    "Sorteio Livre — Política de privacidade\n\n" +
    "1. Busca pelo link: quando você cola o link de uma publicação pública (Instagram, TikTok, YouTube ou Facebook), o servidor envia esse link a um serviço de leitura (Apify) e devolve ao seu navegador os nomes de usuário e textos dos comentários públicos. O resultado fica em memória por até 15 minutos para evitar buscas repetidas e não é gravado em banco de dados.\n\n" +
    "2. Login da Meta (opcional): usado apenas para ler os comentários dos posts da sua conta profissional do Instagram. O token fica criptografado num cookie do seu navegador e some ao clicar em Sair ou em 60 dias.\n\n" +
    "3. Sorteios, histórico e comprovantes ficam no seu navegador (armazenamento local) e podem ser apagados a qualquer momento.\n\n" +
    "Para excluir seus dados: clique em Sair, limpe o histórico no site e, se usou o login da Meta, remova o app em Facebook → Configurações → Integrações comerciais.");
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


  if (p === "/api/link"){
    if (!APIFY) return send(res, 503, { error: { message: "Busca por link ainda não configurada no servidor." } });
    const L = parseLink(url.searchParams.get("url") || "");
    if (!L) return send(res, 400, { error: { message: "Link inválido. Use o link de uma publicação do Instagram, TikTok, YouTube ou Facebook." } });
    const max = Math.min(MAX_COMMENTS, Math.max(20, parseInt(url.searchParams.get("max")) || MAX_COMMENTS));
    L.key += ":" + max;
    const hit = linkCache.get(L.key);
    if (hit && Date.now() - hit.t < 15 * 60e3) return send(res, 200, hit.v);
    const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
    if (!rateOk(ip)) return send(res, 429, { error: { message: `Limite de ${LINK_PER_HOUR} buscas por hora atingido. Tente mais tarde.` } });
    try {
      const v = await fetchByLink(L, max);
      if (!v.comments.length) return send(res, 404, { error: { message: "Não encontrei comentários nesse link. Confira se o post é público e tem comentários." } });
      v.limit = max; v.truncated = v.comments.length >= max;
      linkCache.set(L.key, { t: Date.now(), v });
      if (linkCache.size > 200) linkCache.delete(linkCache.keys().next().value);
      return send(res, 200, v);
    } catch (e){ return send(res, 502, { error: { message: "Não consegui ler esse link agora: " + e.message } }); }
  }

  if (p === "/auth/me"){
    const s = session(req);
    const configured = !!(APP_ID && APP_SECRET), linkFetch = !!APIFY;
    if (!s) return send(res, 200, { server: true, configured, linkFetch, loggedIn: false });
    try {
      const ig = await findIgAccounts(s.t);
      if (!ig.length) return send(res, 200, { server: true, configured, linkFetch, loggedIn: false, expired: true }, { "Set-Cookie": setCookie("sl_sess", "", 0) });
      return send(res, 200, { server: true, configured, linkFetch, loggedIn: true, user: ig[0], accounts: ig });
    } catch (e){ return send(res, 502, { server: true, configured, linkFetch, loggedIn: false, error: e.message }); }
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
