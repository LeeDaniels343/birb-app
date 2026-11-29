// BIRB accounts and bird data: one small API on Netlify Functions, stored in Netlify Blobs.
// Passcodes are salted and hashed with scrypt; sessions are signed tokens; uploads are cleaned of home addresses.
import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";
import ukTowns from "./towns.mjs";
import euTowns from "./eutowns.mjs";
const towns = [...ukTowns, ...euTowns];
import RARE from "./rare.mjs";
import WORDS from "./words.mjs";

export const config = { path: "/api/*" };

const envRaw = (k) => (globalThis.Netlify ? Netlify.env.get(k) : process.env[k]) || "";
/* Live and dev keep their data apart. Netlify's stores are shared by every copy of the site, so the live site reads
   and writes "birb" and every other copy (the dev branch, previews) uses "birb-dev". Nothing done on dev can touch
   members' real accounts. */
let LIVE = true;
const STORE_NAME = () => (LIVE ? "birb" : "birb-dev");
const store = () => globalThis.__BIRB_TEST_STORE__ || (globalThis.__BIRB_TEST_STORES__ && globalThis.__BIRB_TEST_STORES__(STORE_NAME())) || getStore({ name: STORE_NAME(), consistency: "strong" });
function whichSite(req, context) {
  const dc = context && context.deploy && context.deploy.context, host = new URL(req.url).host;
  /* the dev branch and previews always have "--" in their address (dev--birb-app.netlify.app) */
  LIVE = dc ? dc === "production" : !host.includes("--");
  if (globalThis.__BIRB_FORCE_DEV__) LIVE = false;
}

/* settings: site environment variables win; otherwise they live in private storage. The first invite code is only
   stored here as a fingerprint, so it can't be read from the public code. Lee can change it from the admin screen. */
const DEFAULTS = { ADMIN_USER: "lee", INVITE_HASH: "7f3c8c3e84baaca51281a2a418154db18636fe115d68b38ed4c65149f0d85fa8" };
let cfg = null;
async function settings() {
  let c = (await store().get("config/settings", { type: "json" })) || {};
  if (!c.SESSION_SECRET) { c.SESSION_SECRET = crypto.randomBytes(48).toString("base64url"); await store().setJSON("config/settings", c); }
  cfg = c;
  if (!c.FRIENDS_V1) {
    /* before friendships existed everyone shared one flock, so the people already here start as friends with each other */
    const all = await allUsers();
    await Promise.all(all.map((x) => { if (!x.friends) { x.friends = all.filter((y) => y.u !== x.u).map((y) => y.u); x.reqIn = []; x.reqOut = []; return putUser(x); } }));
    c.FRIENDS_V1 = true; await store().setJSON("config/settings", c);
  }
  return c;
}
const env = (k) => envRaw(k) || (cfg && cfg[k]) || DEFAULTS[k] || "";
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
function adminCodeOk(c) {
  if (envRaw("INVITE_CODE")) return c === envRaw("INVITE_CODE").toUpperCase();
  if (cfg && cfg.INVITE_CODE) return c === cfg.INVITE_CODE.toUpperCase();
  return sha(c) === DEFAULTS.INVITE_HASH;
}
/* public codes: one code Lee can post somewhere public (a Reddit thread, say). Each has an on/off switch and a cap on
   how many people can join with it, both set from Admin. Joining with one makes you friends with Lee only. */
const PUBLIC_DEFAULT = { "BIRB-REDDIT": { on: true, cap: 50, used: 0 } };
const pubCodes = () => {
  const out = {}, saved = (cfg && cfg.PUBLIC) || {};
  for (const k of new Set([...Object.keys(PUBLIC_DEFAULT), ...Object.keys(saved)])) out[k] = { ...PUBLIC_DEFAULT[k], ...saved[k] };
  return out;
};
async function savePub(code, fn) {
  const c = (await store().get("config/settings", { type: "json" })) || {};
  const all = { ...pubCodes(), ...(c.PUBLIC || {}) };
  const cur = { on: true, cap: 50, used: 0, ...(PUBLIC_DEFAULT[code] || {}), ...(all[code] || {}) };
  fn(cur); c.PUBLIC = { ...(c.PUBLIC || {}), [code]: cur };
  await store().setJSON("config/settings", c); cfg = c;
  return cur;
}
const PUB_SHUT = { off: "Sign-ups with this code are paused for now. Check back soon.", full: "This code has had all its places taken for now. Check back soon, as more will open." };
/* returns who the code belongs to: a member's personal code makes you friends with them; the admin's code with the admin */
async function inviteFrom(code) {
  const c = String(code || "").trim().toUpperCase();
  if (!c || !/^[A-Z0-9-]{4,32}$/.test(c)) return null;
  const to = await store().get(`invites/${c}`, { type: "text" });
  if (to) { const by = await findUser(to); if (by && by.invite === c) return { by: by.u }; }
  const pc = pubCodes()[c];
  if (pc) return !pc.on ? { shut: PUB_SHUT.off } : (pc.used || 0) >= pc.cap ? { shut: PUB_SHUT.full } : { by: env("ADMIN_USER").toLowerCase(), pub: c };
  if (adminCodeOk(c)) return { by: env("ADMIN_USER").toLowerCase() };
  return null;
}
const CODE_CHARS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const newCode = () => "BIRB-" + Array.from(crypto.randomBytes(6), (b) => CODE_CHARS[b % CODE_CHARS.length]).join("");
async function ensureInvite(user, fresh = false) {
  if (user.invite && !fresh) return user;
  if (user.invite) await store().delete(`invites/${user.invite}`);
  user.invite = newCode();
  await store().set(`invites/${user.invite}`, user.u);
  await saveUser(user, ["invite"]);
  return user;
}

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...headers } });
const fail = (status, message) => json({ error: message }, status);

/* ---------- passcodes and sessions ---------- */
const hashPass = (pass, salt) => crypto.scryptSync(pass, salt, 32, { N: 16384, r: 8, p: 1 }).toString("base64");
const b64u = (buf) => Buffer.from(buf).toString("base64url");
function sign(payload) {
  const body = b64u(JSON.stringify(payload));
  const mac = crypto.createHmac("sha256", env("SESSION_SECRET")).update(body).digest("base64url");
  return `${body}.${mac}`;
}
function verify(token) {
  if (!token || !env("SESSION_SECRET")) return null;
  const [body, mac] = token.split(".");
  if (!body || !mac) return null;
  const want = crypto.createHmac("sha256", env("SESSION_SECRET")).update(body).digest("base64url");
  if (want.length !== mac.length || !crypto.timingSafeEqual(Buffer.from(want), Buffer.from(mac))) return null;
  try { const p = JSON.parse(Buffer.from(body, "base64url").toString()); return p.exp > Date.now() ? p : null; } catch { return null; }
}
/* recovery phrases: six easy words, stored only as a salted hash like a passcode */
const makePhrase = () => Array.from({ length: 6 }, () => WORDS[crypto.randomInt(WORDS.length)]).join(" ");
const normPhrase = (p) => String(p || "").toLowerCase().replace(/[^a-z]+/g, " ").trim();
function setPhrase(user) { const phrase = makePhrase(), salt = crypto.randomBytes(16).toString("base64"); user.rec = { salt, hash: hashPass(phrase, salt), made: new Date().toISOString() }; return phrase; }
const phraseOk = (user, p) => !!user.rec && hashPass(normPhrase(p), user.rec.salt) === user.rec.hash;
/* failed passcode and phrase tries share one lockout */
async function failTry(user) {
  const f = await editUser(user.u, (x) => { x.fails = (x.fails || 0) + 1; if (x.fails >= 5) { x.lockUntil = Date.now() + 15 * 60000; x.fails = 0; } });
  if (f) Object.assign(user, f);
}
const locked = (user) => (user.lockUntil > Date.now() ? `Too many wrong tries. Try again in ${Math.ceil((user.lockUntil - Date.now()) / 60000)} minutes.` : "");

const SESSION_DAYS = 180;
const tokenFor = (user) => sign({ u: user.u, v: user.v || 1, exp: Date.now() + SESSION_DAYS * 864e5 });

/* ---------- users ---------- */
const USERNAME = /^[a-z0-9_-]{2,20}$/;
const RESERVED = new Set(["admin", "api", "birb", "root", "flock", "me", "null", "undefined", "everyone", "all", "sample-birder", "sample"]);
const getUser = async (u) => (u && USERNAME.test(u) ? store().get(`users/${u}`, { type: "json" }) : null);
/* Safe saves. Two requests can touch the same record at once (two people joining with Lee's code, or a friend accepting
   while you upload). A plain save lets the last one win and quietly drops the other's change. So every save reads the
   record, makes its change, and writes only if nobody else wrote in between; if they did, it reads again and redoes the change. */
const pause = (i) => new Promise((r) => setTimeout(r, 15 + Math.random() * 40 * (i + 1)));
async function edit(key, fn, { text = false, init } = {}) {
  for (let i = 0; i < 10; i++) {
    const got = await store().getWithMetadata(key, { type: text ? "text" : "json" });
    let cur = got ? got.data : typeof init === "function" ? init() : init;
    if (cur == null) return null;
    const out = await fn(cur);
    if (out === false) return cur;
    if (out !== undefined) cur = out;
    const opt = !got ? { onlyIfNew: true } : got.etag ? { onlyIfMatch: got.etag } : {};
    const res = text ? await store().set(key, cur, opt) : await store().setJSON(key, cur, opt);
    if (!res || res.modified !== false) return cur;
    await pause(i);
  }
  throw new Error(`Busy saving ${key}`);
}
/* change one person's record; returns the fresh record, or null if they don't exist */
const editUser = (u, fn) => edit(`users/${u}`, fn);
/* save just the named fields of an in-memory record, keeping whatever else changed meanwhile, then refresh the copy */
async function saveUser(user, fields) {
  const fresh = await editUser(user.u, (x) => { for (const f of fields) x[f] = user[f]; });
  if (fresh) Object.assign(user, fresh);
  return user;
}
/* a brand-new record: fails if the key already exists, so two people can't claim one username at the same moment */
const createUser = async (user) => { const r = await store().setJSON(`users/${user.u}`, user, { onlyIfNew: true }); return !r || r.modified !== false; };
const putUser = (user) => store().setJSON(`users/${user.u}`, user);
/* friendship changes, applied to each side as its own safe save */
const LISTS = ["friends", "reqIn", "reqOut"];
const linkSide = (x, other) => { lists(x); x.friends = withOne(x.friends, other); x.reqIn = without(x.reqIn, other); x.reqOut = without(x.reqOut, other); };
const unlinkSide = (x, other) => { lists(x); for (const k of LISTS) x[k] = without(x[k], other); };
async function befriendSafe(a, b) {
  const [fa, fb] = [await editUser(a.u, (x) => linkSide(x, b.u)), await editUser(b.u, (x) => linkSide(x, a.u))];
  if (fa) Object.assign(a, fa); if (fb) Object.assign(b, fb);
}
async function unlinkSafe(a, b) {
  const [fa, fb] = [await editUser(a.u, (x) => unlinkSide(x, b.u)), await editUser(b.u, (x) => unlinkSide(x, a.u))];
  if (fa) Object.assign(a, fa); if (fb) Object.assign(b, fb);
}
/* someone has gone: take them off everyone's lists */
async function dropEverywhere(gone) {
  await Promise.all((await allUsers()).map((x) => (LISTS.some((k) => (x[k] || []).includes(gone)) ? editUser(x.u, (y) => unlinkSide(y, gone)) : null)));
}
const isAdmin = (u) => !!u && u === env("ADMIN_USER").toLowerCase();
async function allUsers() {
  const { blobs } = await store().list({ prefix: "users/" });
  return (await Promise.all(blobs.map((b) => store().get(b.key, { type: "json" })))).filter(Boolean);
}

/* ---------- friends: both people keep the same list, so a friendship is always two-way ---------- */
const lists = (x) => { x.friends = x.friends || []; x.reqIn = x.reqIn || []; x.reqOut = x.reqOut || []; return x; };
const without = (arr, u) => (arr || []).filter((v) => v !== u);
const withOne = (arr, u) => ((arr || []).includes(u) ? arr : [...(arr || []), u]);
const isFriend = (a, b) => !!a && !!b && (a.friends || []).includes(b.u);
const relation = (me, x) => (me.u === x.u ? "me" : isFriend(me, x) ? "friends" : (me.reqOut || []).includes(x.u) ? "sent" : (me.reqIn || []).includes(x.u) ? "received" : "none");

/* a renamed account leaves a pointer behind, so old links and signed-in devices keep working */
async function findUser(u) {
  const user = await getUser(u);
  if (user) return user;
  if (!u || !USERNAME.test(u)) return null;
  const to = await store().get(`aliases/${u}`, { type: "text" });
  return to ? getUser(to) : null;
}
async function sessionUser(req) {
  const auth = req.headers.get("authorization") || "";
  const p = verify(auth.replace(/^Bearer\s+/i, ""));
  if (!p) return null;
  const user = await findUser(p.u);
  return user && (user.v || 1) === p.v ? user : null;
}

const AVATAR_KEYS = new Set(["head", "beak", "wing", "legs", "tail", "eyes", "cHead", "cBody", "cWing", "cBelly", "extra", "bg", "turn"]);
function cleanAvatar(a) {
  if (!a || typeof a !== "object") return null;
  const out = {};
  for (const [k, v] of Object.entries(a)) if (AVATAR_KEYS.has(k) && typeof v === "string" && v.length <= 24 && /^[#\w ]+$/.test(v)) out[k] = v;
  return out;
}
const cleanPins = (p) => (Array.isArray(p) ? [...new Set(p.filter((x) => typeof x === "string" && /^[a-z0-9-]{1,24}$/.test(x)))].slice(0, 3) : []);
/* earned badges: id -> the date of the sighting that earned it; only ever added to */
const cleanBadges = (o) => { const out = {}; if (o && typeof o === "object" && !Array.isArray(o)) for (const [k, v] of Object.entries(o).slice(0, 200)) if (/^[a-z0-9-]{1,24}$/.test(k) && typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v)) out[k] = v; return out; };
const VIS = new Set(["public", "friends", "private"]);
const visOf = (x) => (!x.visibility || x.visibility === "group" ? "friends" : x.visibility);
const cleanFav = (f) => (f && typeof f === "object" && typeof f.name === "string" && f.name.length <= 80 ? { name: f.name.slice(0, 80), sci: String(f.sci || "").slice(0, 80) } : null);
const publicMe = (user) => ({
  u: user.u, name: user.name || user.u, avatar: user.avatar || null, visibility: visOf(user),
  admin: isAdmin(user.u), birds: user.birds || null, joined: user.joined, mustChange: !!user.mustChange, favourite: user.favourite || null,
  invite: user.invite || null, requests: (user.reqIn || []).length, friends: (user.friends || []).length,
  hasRecovery: !!user.rec, hidden: user.hidden || [], pins: user.pins || [], badges: user.badges || {},
  suggest: typeof user.suggest === "boolean" ? user.suggest : null,
});
const canSee = (owner, viewer) => {
  const vis = visOf(owner);
  if (viewer && viewer.u === owner.u) return true;
  if (vis === "public") return true;
  if (vis === "friends") return isFriend(owner, viewer);
  return false;
};
/* what other people see of an account; their birds only if they're allowed to */
const card = (user, viewer) => {
  const ok = canSee(user, viewer);
  return { u: user.u, name: user.name || user.u, avatar: user.avatar || null, visibility: visOf(user), birds: ok ? user.birds || null : null, hidden: !ok && !!user.birds, owner: isAdmin(user.u), favourite: ok ? user.favourite || null : null, joined: user.joined || null, pins: ok ? user.pins || [] : [], badges: ok ? user.badges || {} : {}, invitedBy: user.invitedBy || null };
};
const mini = (user) => ({ u: user.u, name: user.name || user.u, avatar: user.avatar || null, owner: isAdmin(user.u) });

/* ---------- notifications: a short inbox per person ---------- */
const INBOX_MAX = 60;
const REACTIONS = ["🎉", "👏", "🙌", "❤️", "😮"];
const getInbox = async (u) => (await store().get(`inbox/${u}`, { type: "json" })) || { items: [], read: "" };
/* adds one item; a run of uploads from the same friend while unread is merged into one item */
async function notify(u, item0, mergeBirds = false) {
  if (!u) return;
  await edit(`inbox/${u}`, (box) => { addItem(box, item0, mergeBirds); }, { init: () => ({ items: [], read: "" }) });
}
function addItem(box, item, mergeBirds) {
  const now = new Date().toISOString();
  box.items = box.items || [];
  item = { id: crypto.randomBytes(6).toString("base64url"), t: now, ...item };
  if (mergeBirds && item.kind === "badges") {
    const i = box.items.findIndex((x) => x.kind === "badges" && x.by.u === item.by.u && x.t > (box.read || "") && !x.reacted && Date.now() - Date.parse(x.t) < 6 * 3600e3);
    if (i >= 0) { const old = box.items.splice(i, 1)[0]; item = { ...old, t: now, ids: [...new Set([...(old.ids || []), ...(item.ids || [])])].slice(0, 20) }; }
  } else if (mergeBirds) {
    const i = box.items.findIndex((x) => x.kind === "birds" && x.by.u === item.by.u && x.t > (box.read || "") && Date.now() - Date.parse(x.t) < 6 * 3600e3);
    if (i >= 0) {
      const old = box.items.splice(i, 1)[0];
      item = { ...old, t: now, ups: [...(old.ups || []), ...(item.ups || [])].slice(-20), added: (old.added || 0) + (item.added || 0), species: item.species || old.species, places: item.places || old.places, first: old.first || item.first, newSpecies: [...new Set([...(old.newSpecies || []), ...(item.newSpecies || [])])] };
    }
  }
  box.items.unshift(item);
  box.items = box.items.slice(0, INBOX_MAX);
}
const speciesIn = (csv) => { const m = new Map(); for (const r of toObjs(csv).objs) if (r["Common Name"]) m.set(r["Common Name"], r["Scientific Name"] || ""); return m; };
const visibleRows = (user, objs) => { const h = new Set(user.hidden || []); return h.size ? objs.filter((r) => !h.has(r["Common Name"])) : objs; };
function hideFromCsv(user, csv) {
  if (!(user.hidden || []).length) return csv;
  const { head, objs } = toObjs(csv);
  return [head.join(","), ...visibleRows(user, objs).map((r) => head.map((h) => cell(r[h] || "")).join(","))].join("\n");
}
const isRare = (sci) => RARE.has(String(sci || "").split(" ").slice(0, 2).join(" "));

/* ---------- CSV clean-up ---------- */
function parseCSV(text) {
  const rows = []; let row = [], f = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
    else if (c === '"') q = true;
    else if (c === ",") { row.push(f); f = ""; }
    else if (c === "\n") { row.push(f); rows.push(row); row = []; f = ""; }
    else if (c !== "\r") f += c;
  }
  if (f !== "" || row.length) { row.push(f); rows.push(row); }
  return rows.filter((r) => r.some((x) => x.trim() !== ""));
}
const cell = (v) => (/[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);
const KEEP = ["Submission ID", "Common Name", "Scientific Name", "Taxonomic Order", "Count", "State/Province", "County", "Location ID", "Location", "Latitude", "Longitude", "Date", "Time", "Protocol", "Duration (Min)", "Number of Observers"];
const ROAD = /^\s*\d+[a-z]?\s|\b(road|street|lane|avenue|close|drive|crescent|terrace|gardens|grove|court|cottages?|farm|house|mews|place|row|walk|way|home)\b/i;
/* names people give their own garden: "Back garden", "My yard", "Balcony", "Our flat" */
const HOME = /\b(my|our|back|front|rear|side)\s+(garden|yard|patch)\b|\b(back ?yard|balcony|flat|apartment)\b/i;
/* elsewhere in Europe: a street name with a house number ("Calle Mayor 12", "Rue de la Paix 4"), or words for home */
const EU_STREET = /\b(calle|c\/|avda\.?|avenida|carrer|rua|rue|via|viale|strasse|straße|str\.|gasse|ulica|ul\.|straat|laan|vej|gatan|gata)\b[^,]*\d/i;
const EU_HOME = /\b(casa|mi jard[ií]n|jard[ií]n de casa|huerto de casa|mi terraza|garten|zuhause|zu hause|tuin|thuis|maison|chez moi|jardin de la maison|giardino di casa|hjemme|hemma)\b/i;
const looksHome = (loc) => ROAD.test(loc || "") || HOME.test(loc || "") || EU_STREET.test(loc || "") || EU_HOME.test(loc || "");
const PRIVATE_ID = /^P[0-9a-f]{8}$/;
/* the stand-in for a private place: an area name, a ~1 km position and a fixed id */
function privateSpot(priv, loc, lat, lng) {
  if (!priv.has(loc)) {
    const t = nearestTown(lng, lat);
    priv.set(loc, { name: t ? `Near ${t}` : "A private spot", lat: lat.toFixed(2), lng: lng.toFixed(2), id: "P" + crypto.createHash("sha1").update(loc).digest("hex").slice(0, 8) });
  }
  return priv.get(loc);
}
function nearestTown(lng, lat) {
  let best = null, bd = Infinity;
  const k = Math.cos((lat * Math.PI) / 180);
  for (const [name, x, y] of towns) { const d = ((x - lng) * k) ** 2 + (y - lat) ** 2; if (d < bd) { bd = d; best = name; } }
  return bd < 0.25 ? best : null;
}
/* keeps only the columns the app uses; places that look like a home get an area name, a ~1 km position and no checklist link */
function cleanCSV(text) {
  const rows = parseCSV(text.replace(/^﻿/, ""));
  if (rows.length < 2) throw new Error("The file is empty.");
  const head = rows[0].map((h) => h.trim());
  const ix = Object.fromEntries(head.map((h, i) => [h, i]));
  for (const need of ["Common Name", "Latitude", "Longitude", "Date"]) if (!(need in ix)) throw new Error("This doesn't look like an eBird 'Download My Data' export.");
  const cols = KEEP.filter((h) => h in ix);
  const priv = new Map(), species = new Set(), places = new Set();
  let first = "", last = "";
  const out = [cols.join(",")];
  for (const r of rows.slice(1)) {
    const get = (h) => (ix[h] != null ? (r[ix[h]] || "").trim() : "");
    const lat = parseFloat(get("Latitude")), lng = parseFloat(get("Longitude"));
    if (!get("Common Name") || !isFinite(lat) || !isFinite(lng)) continue;
    const rec = Object.fromEntries(cols.map((h) => [h, get(h)]));
    if (looksHome(rec.Location)) {
      const p = privateSpot(priv, rec.Location, lat, lng);
      rec.Location = p.name; rec.Latitude = p.lat; rec.Longitude = p.lng; rec["Submission ID"] = "";
      if ("Location ID" in rec) rec["Location ID"] = p.id;
    }
    species.add(rec["Common Name"]); places.add(rec["Location ID"] || rec.Location);
    const d = rec.Date; if (d && (!first || d < first)) first = d; if (d && d > last) last = d;
    out.push(cols.map((h) => cell(rec[h])).join(","));
  }
  if (out.length < 2) throw new Error("No sightings with coordinates were found in this file.");
  return { csv: out.join("\n"), stats: { species: species.size, rows: out.length - 1, places: places.size, first, last, privatePlaces: priv.size } };
}

/* the app gzips uploads; some hosts unpack them on the way in, so look at the bytes, not the header */
/* merge a newly cleaned upload into what's already stored: same sighting = same key, so only new ones are added */
function rowKey(r) {
  const sub = r["Submission ID"], name = r["Common Name"];
  return sub ? `${sub}|${name}` : `${r["Location ID"] || r.Location}|${r.Date}|${r.Time || ""}|${name}`;
}
function toObjs(csv) {
  const rows = parseCSV(csv); if (!rows.length) return { head: [], objs: [] };
  const head = rows[0];
  return { head, objs: rows.slice(1).map((r) => Object.fromEntries(head.map((h, i) => [h, r[i] || ""]))) };
}
/* the newest bird on someone's list: the species whose first sighting is most recent */
function latestLifer(objs, hid = new Set()) {
  const first = new Map();
  for (const r of objs) { const n = r["Common Name"], d = r.Date; if (!n || !d || hid.has(n)) continue; if (!first.has(n) || d < first.get(n)) first.set(n, d); }
  let best = null; for (const [n, d] of first) if (!best || d > best.date) best = { name: n, date: d };
  return best;
}
function statsOf(objs, privatePlaces = 0) {
  const species = new Set(), places = new Set(); let first = "", last = "";
  for (const r of objs) { species.add(r["Common Name"]); places.add(r["Location ID"] || r.Location); const d = r.Date; if (d && (!first || d < first)) first = d; if (d && d > last) last = d; }
  return { species: species.size, rows: objs.length, places: places.size, first, last, privatePlaces };
}
function mergeCSV(oldCsv, newCsv, privatePlaces) {
  const a = toObjs(oldCsv), b = toObjs(newCsv);
  const head = [...b.head, ...a.head.filter((h) => !b.head.includes(h))];
  const map = new Map();
  for (const r of a.objs) map.set(rowKey(r), r);
  const before = new Set(a.objs.map((r) => r["Common Name"]));
  let added = 0; const newSpecies = new Set();
  for (const r of b.objs) { const k = rowKey(r); if (!map.has(k)) { added++; if (!before.has(r["Common Name"])) newSpecies.add(r["Common Name"]); } map.set(k, r); }
  const objs = [...map.values()].sort((x, y) => (x.Date < y.Date ? -1 : x.Date > y.Date ? 1 : 0));
  const csv = [head.join(","), ...objs.map((r) => head.map((h) => cell(r[h] || "")).join(","))].join("\n");
  return { csv, stats: { ...statsOf(objs, privatePlaces), added, newSpecies: [...newSpecies] } };
}

async function readBody(req) {
  const buf = new Uint8Array(await req.arrayBuffer());
  if (buf.length > 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    const ds = new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"));
    return new Response(ds).text();
  }
  return new TextDecoder("utf-8").decode(buf);
}
const jsonBody = async (req) => { try { return await req.json(); } catch { return {}; } };

/* ---------- dev copy: sample members ---------- */
const SAMPLE_BIRDS = [["European Robin", "Erithacus rubecula"], ["Eurasian Wren", "Troglodytes troglodytes"], ["Eurasian Blackbird", "Turdus merula"], ["Great Tit", "Parus major"], ["Eurasian Blue Tit", "Cyanistes caeruleus"], ["Common Chiffchaff", "Phylloscopus collybita"], ["Eurasian Blackcap", "Sylvia atricapilla"], ["Common Chaffinch", "Fringilla coelebs"], ["European Goldfinch", "Carduelis carduelis"], ["Eurasian Magpie", "Pica pica"], ["Carrion Crow", "Corvus corone"], ["Common Wood-Pigeon", "Columba palumbus"], ["Tawny Owl", "Strix aluco"], ["Eurasian Nuthatch", "Sitta europaea"], ["Long-tailed Tit", "Aegithalos caudatus"], ["Goldcrest", "Regulus regulus"], ["Eurasian Curlew", "Numenius arquata"], ["Common Redshank", "Tringa totanus"], ["Herring Gull", "Larus argentatus"], ["Eurasian Oystercatcher", "Haematopus ostralegus"]];
const SAMPLE_SPAIN = [["European Robin", "Erithacus rubecula"], ["Eurasian Blackbird", "Turdus merula"], ["Great Tit", "Parus major"], ["Sardinian Warbler", "Curruca melanocephala"], ["Spotless Starling", "Sturnus unicolor"], ["Eurasian Hoopoe", "Upupa epops"], ["European Serin", "Serinus serinus"], ["Iberian Green Woodpecker", "Picus sharpei"], ["Crested Lark", "Galerida cristata"], ["Zitting Cisticola", "Cisticola juncidis"], ["Monk Parakeet", "Myiopsitta monachus"], ["Azure-winged Magpie", "Cyanopica cooki"], ["Common Nightingale", "Luscinia megarhynchos"], ["Scops Owl", "Otus scops"]];
const SAMPLE_GREECE = [["Eurasian Collared-Dove", "Streptopelia decaocto"], ["House Sparrow", "Passer domesticus"], ["Hooded Crow", "Corvus cornix"], ["Great Tit", "Parus major"], ["Sardinian Warbler", "Curruca melanocephala"], ["European Goldfinch", "Carduelis carduelis"], ["Little Owl", "Athene noctua"], ["Yellow-legged Gull", "Larus michahellis"], ["Common Kestrel", "Falco tinnunculus"], ["Crested Lark", "Galerida cristata"], ["Eurasian Blackbird", "Turdus merula"], ["Blue Rock-Thrush", "Monticola solitarius"], ["Masked Shrike", "Lanius nubicus"], ["Western Rock Nuthatch", "Sitta neumayer"], ["Eurasian Jay", "Garrulus glandarius"], ["Common Kingfisher", "Alcedo atthis"]];
const SAMPLE_PEOPLE = [
  { u: "sample-priya", name: "Priya (sample)", county: "Leeds", region: "GB-ENG", lat: 53.83, lng: -1.53, birds: SAMPLE_BIRDS.slice(0, 15), friend: true },
  { u: "sample-tom", name: "Tom (sample)", county: "Lancashire", region: "GB-ENG", lat: 53.76, lng: -2.7, birds: SAMPLE_BIRDS.slice(0, 8).concat(SAMPLE_BIRDS.slice(16)), friend: true },
  { u: "sample-ruth", name: "Ruth (sample)", county: "Devon", region: "GB-ENG", lat: 50.72, lng: -3.53, birds: SAMPLE_BIRDS.slice(2, 14), friend: false },
  { u: "sample-ewan", name: "Ewan (sample)", county: "Edinburgh", region: "GB-SCT", lat: 55.95, lng: -3.19, birds: SAMPLE_BIRDS.slice(0, 6).concat(SAMPLE_BIRDS.slice(13, 18)), friend: false },
  { u: "sample-lucia", name: "Lucía (sample)", county: "Madrid", region: "ES-MD", lat: 40.42, lng: -3.7, birds: SAMPLE_SPAIN, friend: false },
  { u: "sample-javi", name: "Javi (sample)", county: "Málaga", region: "ES-AN", lat: 36.72, lng: -4.42, birds: SAMPLE_SPAIN.slice(0, 10), friend: true },
  { u: "sample-eleni", name: "Eleni (sample)", county: "Attica", region: "GR-I", lat: 37.97, lng: 23.72, birds: SAMPLE_GREECE, friend: true },
  { u: "sample-nikos", name: "Nikos (sample)", county: "Thessaloniki", region: "GR-B", lat: 40.62, lng: 22.94, birds: SAMPLE_GREECE.slice(0, 7).concat(SAMPLE_GREECE.slice(12)), friend: false },
];
async function seedSamples(admin) {
  const head = KEEP.join(","), made = [];
  for (const p of SAMPLE_PEOPLE) {
    const day = (i) => `2026-${String(9 + (i % 3)).padStart(2, "0")}-${String(1 + ((i * 7) % 27)).padStart(2, "0")}`;
    const rows = p.birds.map(([n, sci], i) => [`S${p.u}${i}`, n, sci, i + 1, "X", p.region, p.county, `L${p.u}${i % 3}`, `${p.county} park ${(i % 3) + 1}`, (p.lat + (i % 3) * 0.02).toFixed(4), (p.lng + (i % 4) * 0.02).toFixed(4), day(i), "07:30", "Incidental", "", "1"].map(cell).join(","));
    const csv = [head, ...rows].join("\n"), objs = toObjs(csv).objs;
    const user = { u: p.u, name: p.name, salt: "x", hash: crypto.randomBytes(16).toString("base64"), v: 1, joined: new Date().toISOString(), visibility: "friends", avatar: cleanAvatar(null), fails: 0, lockUntil: 0, friends: [], reqIn: [], reqOut: [], invitedBy: admin.u, suggest: true, sample: true,
      birds: { ...statsOf(objs, 0), updated: new Date().toISOString(), latest: latestLifer(objs, new Set()) } };
    if (p.friend) linkSide(user, admin.u);
    await store().setJSON(`users/${p.u}`, user);
    await store().set(`csv/${p.u}`, csv);
    if (!(await store().get(`invites/${user.invite || "-"}`, { type: "text" }))) { user.invite = null; await ensureInvite(user); }
    if (p.friend) await editUser(admin.u, (x) => linkSide(x, p.u)); else await editUser(admin.u, (x) => unlinkSide(x, p.u));
    made.push(p.u);
  }
  return made;
}

/* ---------- birders to meet ----------
   Only people who've said yes to being suggested are ever shown. What's shown is their name, birb, species count
   and county, plus what you have in common. Their actual sightings stay behind the usual friends rule. */
const matchKey = (x) => (x.birds ? `${x.birds.updated || ""}|${x.birds.rows || 0}|${(x.hidden || []).length}` : "");
async function matchOf(x) {
  if (!x.birds) return { sp: [], county: "" };
  if (x.match && x.match.key === matchKey(x)) return x.match;
  const csv = await store().get(`csv/${x.u}`, { type: "text" });
  const vis = csv ? visibleRows(x, toObjs(csv).objs) : [];
  const counties = new Map();
  for (const r of vis) { const c = (r.County || "").trim(); if (c) counties.set(c, (counties.get(c) || 0) + 1); }
  const county = [...counties].sort((a, b) => b[1] - a[1])[0];
  const match = { key: matchKey(x), sp: [...new Set(vis.map((r) => r["Common Name"]).filter(Boolean))].slice(0, 800), county: county ? county[0] : "" };
  await editUser(x.u, (y) => { y.match = match; });
  return match;
}
async function suggestionsFor(me) {
  lists(me);
  const skip = new Set([me.u, ...me.friends, ...(me.hideSug || [])]);
  const pool = (await allUsers()).filter((x) => x.suggest === true && !skip.has(x.u));
  const mine = await matchOf(me), have = new Set(mine.sp);
  /* how many people in the pool have each bird, so the "has heard" hook picks something special */
  const rows = [];
  for (const x of pool) rows.push({ x, m: await matchOf(x) });
  const seen = new Map(); for (const { m } of rows) for (const n of m.sp) seen.set(n, (seen.get(n) || 0) + 1);
  return rows.map(({ x, m }) => {
    const common = m.sp.filter((n) => have.has(n)).length;
    const sameCounty = !!(m.county && mine.county && m.county === mine.county);
    const extra = have.size ? m.sp.filter((n) => !have.has(n)).sort((a, b) => (seen.get(a) || 0) - (seen.get(b) || 0))[0] || "" : "";
    const score = common + (sameCounty ? 8 : 0) + Math.min(m.sp.length, 40) / 20 + (x.birds ? 0 : -1);
    return { ...mini(x), species: x.birds ? x.birds.species : 0, county: m.county, common, sameCounty, extra, requested: me.reqOut.includes(x.u), asked: me.reqIn.includes(x.u), joined: x.joined || null, score };
  }).sort((a, b) => b.score - a.score || (a.joined < b.joined ? 1 : -1)).slice(0, 30).map(({ score, ...r }) => r);
}

/* ---------- data check: finds anything out of step and, when asked, puts it right ---------- */
const csvBad = (objs) => objs.filter((r) => !r["Common Name"] || !isFinite(parseFloat(r.Latitude)) || !isFinite(parseFloat(r.Longitude)) || !/^\d{4}-\d{2}-\d{2}$/.test(r.Date || "")).length;
const privCount = (objs) => new Set(objs.filter((r) => PRIVATE_ID.test(r["Location ID"] || "")).map((r) => r["Location ID"])).size;
/* home-looking places that slipped through before the wider check existed */
function blurHomes(csv) {
  const { head, objs } = toObjs(csv), priv = new Map(); let changed = 0;
  for (const r of objs) {
    if (PRIVATE_ID.test(r["Location ID"] || "") || !looksHome(r.Location)) continue;
    const lat = parseFloat(r.Latitude), lng = parseFloat(r.Longitude); if (!isFinite(lat) || !isFinite(lng)) continue;
    const p = privateSpot(priv, r.Location, lat, lng);
    r.Location = p.name; r.Latitude = p.lat; r.Longitude = p.lng; if ("Submission ID" in r) r["Submission ID"] = ""; if (head.includes("Location ID")) r["Location ID"] = p.id;
    changed++;
  }
  return { csv: [head.join(","), ...objs.map((r) => head.map((h) => cell(r[h] || "")).join(","))].join("\n"), changed, places: priv.size };
}
async function audit(fix) {
  const users = await allUsers(), by = new Map(users.map((x) => [x.u, x]));
  const { blobs: aliasB } = await store().list({ prefix: "aliases/" });
  const alias = new Map(await Promise.all(aliasB.map(async (a) => [a.key.slice(8), await store().get(a.key, { type: "text" })])));
  const live = (u) => (by.has(u) ? u : by.has(alias.get(u)) ? alias.get(u) : null);
  const C = {}, add = (id, who) => { (C[id] = C[id] || new Set()).add(who); };
  const jobs = new Map(); /* user -> list of changes to their own record */
  const job = (u, f) => { if (!jobs.has(u)) jobs.set(u, []); jobs.get(u).push(f); };

  for (const x of users) {
    lists(x);
    for (const k of LISTS) for (const v of x[k]) {
      const to = live(v);
      if (!to || to === x.u) { add("gone", x.u); job(x.u, (y) => { y[k] = without(y[k], v); }); }
      else if (to !== v) { add("gone", x.u); job(x.u, (y) => { y[k] = withOne(without(y[k], v), to); }); }
    }
    for (const f of x.friends) {
      const o = by.get(live(f)); if (!o || o.u === x.u) continue;
      if (!(o.friends || []).includes(x.u)) { add("oneway", `${x.u}~${o.u}`); job(o.u, (y) => linkSide(y, x.u)); job(x.u, (y) => linkSide(y, o.u)); }
      if (x.reqIn.includes(o.u) || x.reqOut.includes(o.u)) { add("requests", x.u); job(x.u, (y) => { y.reqIn = without(y.reqIn, o.u); y.reqOut = without(y.reqOut, o.u); }); }
    }
    for (const t of x.reqOut) { const o = by.get(live(t)); if (o && !x.friends.includes(o.u) && !(o.reqIn || []).includes(x.u)) { add("requests", x.u); job(o.u, (y) => { lists(y); y.reqIn = withOne(y.reqIn, x.u); }); } }
    for (const t of x.reqIn) { const o = by.get(live(t)); if (o && !x.friends.includes(o.u) && !(o.reqOut || []).includes(x.u)) { add("requests", x.u); job(o.u, (y) => { lists(y); y.reqOut = withOne(y.reqOut, x.u); }); } }
    if (!x.invite) { add("invites", x.u); }
  }

  /* each person's birds: file readable, counts match, homes blurred */
  const homes = { people: 0, places: 0 }, pins = { people: 0, places: 0 };
  const csvFix = new Map();
  for (const x of users) {
    const csv = await store().get(`csv/${x.u}`, { type: "text" });
    if (!csv) { if (x.birds) { add("counts", x.u); job(x.u, (y) => { y.birds = null; }); } continue; }
    const objs = toObjs(csv).objs;
    if (csvBad(objs)) add("broken", x.u);
    const hp = new Set(objs.filter((r) => !PRIVATE_ID.test(r["Location ID"] || "") && looksHome(r.Location)).map((r) => r.Location));
    if (hp.size) { homes.people++; homes.places += hp.size; add("homes", x.u); csvFix.set(x.u, true); }
    const pp = new Set(objs.filter((r) => !PRIVATE_ID.test(r["Location ID"] || "") && /-?\d{1,2}\.\d{3,}\s*,\s*-?\d{1,3}\.\d{3,}/.test(r.Location || "")).map((r) => r.Location));
    if (pp.size) { pins.people++; pins.places += pp.size; }
    const vis = visibleRows(x, objs), want = statsOf(vis, privCount(objs)), b = x.birds || {};
    if (!x.birds || ["species", "rows", "places", "first", "last"].some((k) => b[k] !== want[k]) || !b.latest) {
      add("counts", x.u); if (!csvFix.has(x.u)) csvFix.set(x.u, false);
    }
  }

  /* leftover files from removed accounts, and invite links that point at the wrong person */
  const left = [];
  for (const pre of ["csv/", "inbox/"]) { const { blobs } = await store().list({ prefix: pre }); for (const b of blobs) if (!by.has(b.key.slice(pre.length))) left.push(b.key); }
  const { blobs: invB } = await store().list({ prefix: "invites/" }), badInv = [];
  for (const b of invB) { const to = await store().get(b.key, { type: "text" }), o = by.get(to); if (!o || o.invite !== b.key.slice(8)) badInv.push(b.key); }

  const fixed = [];
  if (fix) {
    for (const [u, fs] of jobs) await editUser(u, (y) => { lists(y); for (const f of fs) f(y); });
    for (const [u, blur] of csvFix) {
      let csv = null, priv = 0;
      if (blur) csv = await edit(`csv/${u}`, (c) => { const r = blurHomes(c); return r.changed ? r.csv : false; }, { text: true });
      else csv = await store().get(`csv/${u}`, { type: "text" });
      if (!csv) continue;
      const objs = toObjs(csv).objs; priv = privCount(objs);
      await editUser(u, (y) => { const vis = visibleRows(y, objs); y.birds = { ...(y.birds || {}), ...statsOf(vis, priv), latest: latestLifer(objs, new Set(y.hidden || [])), updated: (y.birds && y.birds.updated) || new Date().toISOString() }; });
    }
    for (const x of users) if (!x.invite) { const f = await getUser(x.u); if (f && !f.invite) await ensureInvite(f); }
    for (const k of [...left, ...badInv]) await store().delete(k);
    fixed.push("done");
  }
  const n = (id) => (C[id] ? C[id].size : 0);
  const checks = [
    { id: "oneway", label: "Friendships work both ways", bad: n("oneway"), note: n("oneway") ? `${n("oneway")} friendship${n("oneway") > 1 ? "s" : ""} only on one side, so one person can't see the other's birds. Fix makes them two-way.` : "" },
    { id: "requests", label: "Friend requests match up", bad: n("requests"), note: n("requests") ? `${n("requests")} ${n("requests") > 1 ? "people have" : "person has"} a request out of step. Fix tidies them.` : "" },
    { id: "gone", label: "No links to removed people", bad: n("gone"), note: n("gone") ? `${n("gone")} ${n("gone") > 1 ? "people still list" : "person still lists"} someone who has left or renamed. Fix updates or clears them.` : "" },
    { id: "counts", label: "Bird counts match the files", bad: n("counts"), note: n("counts") ? `${n("counts")} ${n("counts") > 1 ? "people's" : "person's"} species or place counts are out of date. Fix recounts from their file. No sightings change.` : "" },
    { id: "broken", label: "Every bird file reads cleanly", bad: n("broken"), note: n("broken") ? `${n("broken")} ${n("broken") > 1 ? "files have" : "file has"} rows with a missing name, date or position. Those rows are skipped on the map. Nothing to fix here.` : "", info: true },
    { id: "homes", label: "Home spots are blurred", bad: n("homes"), note: n("homes") ? `${homes.places} place${homes.places > 1 ? "s" : ""} across ${homes.people} ${homes.people > 1 ? "people" : "person"} look like a home (such as "back garden" or "balcony") and still show an exact spot. Fix moves them to "Near [town]" at about 1 km.` : "" },
    { id: "invites", label: "Invite codes all work", bad: n("invites") + badInv.length, note: n("invites") + badInv.length ? "Some invite codes are missing or point to the wrong person. Fix makes fresh ones where needed." : "" },
    { id: "left", label: "Nothing left behind by removed accounts", bad: left.length, note: left.length ? `${left.length} leftover file${left.length > 1 ? "s" : ""} (birds or notifications) from accounts that were deleted. Fix removes them.` : "" },
  ];
  const info = pins.places ? `${pins.places} place${pins.places > 1 ? "s" : ""} across ${pins.people} ${pins.people > 1 ? "people are" : "person is"} named by map pin coordinates. These are usually birding spots, so they stay as they are.` : "";
  return { people: users.length, withBirds: users.filter((x) => x.birds).length, checks, info, fixed: fix };
}

/* a deleted account takes its feedback with it */
async function dropFeedback(u) {
  const all = await store().get("feedback/all", { type: "json" });
  if (all && all.some((x) => x.u === u)) await store().setJSON("feedback/all", all.filter((x) => x.u !== u));
}

/* ---------- routes ---------- */
export default async (req, context) => {
  whichSite(req, context);
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/api\/?/, "").replace(/\/$/, "");
  const m = req.method;
  try {
    await settings();

    if (path === "join" && m === "POST") {
      const b = await jsonBody(req);
      const u = String(b.username || "").trim().toLowerCase();
      const inv = await inviteFrom(b.invite);
      if (!inv) return fail(403, "That invite code isn't right. Check it with whoever sent it.");
      if (inv.shut) return fail(403, inv.shut);
      if (!USERNAME.test(u) || RESERVED.has(u)) return fail(400, "Usernames are 2 to 20 letters, numbers, - or _.");
      if (String(b.passcode || "").length < 6) return fail(400, "Passcodes need at least 6 characters.");
      if (b.age13 !== true) return fail(400, "BIRB is for people aged 13 and over. Tick the box to say you are.");
      if (await getUser(u)) return fail(409, "That username is taken. Try another.");
      const salt = crypto.randomBytes(16).toString("base64");
      const user = { u, name: String(b.name || u).slice(0, 40), salt, hash: hashPass(String(b.passcode), salt), v: 1, joined: new Date().toISOString(), visibility: isAdmin(u) ? "public" : "friends", avatar: cleanAvatar(b.avatar), fails: 0, lockUntil: 0, friends: [], reqIn: [], reqOut: [], invitedBy: inv.by, suggest: b.suggest === true };
      if (inv.pub) user.via = inv.pub;
      await store().delete(`aliases/${u}`);
      /* the person who invited you, plus Lee, who starts as everyone's friend (you can remove him) */
      const recovery = setPhrase(user);
      const firsts = [...new Set([inv.by, env("ADMIN_USER").toLowerCase()])].filter((x) => x && x !== u);
      const told = [];
      const others = (await Promise.all(firsts.map(findUser))).filter(Boolean);
      for (const o of others) linkSide(user, o.u);
      if (!(await createUser(user))) return fail(409, "That username is taken. Try another.");
      if (inv.pub) await savePub(inv.pub, (p) => { p.used = (p.used || 0) + 1; });
      for (const o of others) { await editUser(o.u, (x) => linkSide(x, user.u)); told.push(o.u); }
      for (const t of told) await notify(t, { kind: "joined", by: mini(user), viaYou: t === inv.by });
      await ensureInvite(user);
      return json({ token: tokenFor(user), me: publicMe(user), recovery }, 201);
    }

    /* who an invite link is from, so the welcome card can say so; shows only their name and bird */
    if (path === "invite" && m === "GET") {
      const inv = await inviteFrom(url.searchParams.get("code"));
      if (inv && inv.shut) return fail(410, inv.shut);
      const by = inv && inv.by && (await findUser(inv.by));
      if (!by) return fail(404, "That invite link isn't working any more. Ask your friend for a new one.");
      return json({ by: mini(by), pub: !!inv.pub });
    }

    if (path === "login" && m === "POST") {
      const b = await jsonBody(req);
      const user = await findUser(String(b.username || "").trim().toLowerCase());
      if (!user) return fail(401, "That username and passcode don't match.");
      if (user.lockUntil > Date.now()) return fail(429, `Too many wrong tries. Try again in ${Math.ceil((user.lockUntil - Date.now()) / 60000)} minutes.`);
      if (hashPass(String(b.passcode || ""), user.salt) !== user.hash) { await failTry(user); return fail(401, "That username and passcode don't match."); }
      if (user.fails || user.lockUntil) { user.fails = 0; user.lockUntil = 0; await saveUser(user, ["fails", "lockUntil"]); }
      return json({ token: tokenFor(user), me: publicMe(user) });
    }

    /* forgotten passcode: username + recovery phrase + a new passcode. The phrase is replaced once used. */
    if (path === "recover" && m === "POST") {
      const b = await jsonBody(req);
      const NO = "That username and recovery phrase don't match. If you never saved a phrase, ask Lee to reset your passcode.";
      const user = await findUser(String(b.username || "").trim().toLowerCase());
      if (!user || !user.rec) return fail(401, NO);
      if (locked(user)) return fail(429, locked(user));
      if (!phraseOk(user, b.phrase)) { await failTry(user); return fail(401, NO); }
      if (String(b.passcode || "").length < 6) return fail(400, "Passcodes need at least 6 characters.");
      user.salt = crypto.randomBytes(16).toString("base64"); user.hash = hashPass(String(b.passcode), user.salt);
      user.v = (user.v || 1) + 1; user.fails = 0; user.lockUntil = 0; user.mustChange = false;
      const recovery = setPhrase(user);
      await saveUser(user, ["salt", "hash", "v", "fails", "lockUntil", "mustChange", "rec"]);
      return json({ token: tokenFor(user), me: publicMe(user), recovery });
    }

    /* which copy this is, so the app can show a DEV label */
    if (path === "site" && m === "GET") return json({ live: LIVE });

    /* anonymous problem reports from the app, so Lee can see what breaks on which phones */
    if (path === "report" && m === "POST") {
      const raw = await req.text();
      if (raw.length > 6000) return json({ ok: true });
      let b = {}; try { b = JSON.parse(raw); } catch { return json({ ok: true }); }
      const cut = (v, n) => String(v ?? "").slice(0, n);
      const item = { t: new Date().toISOString(), kind: cut(b.kind, 30), msg: cut(b.msg, 300), where: cut(b.where, 300), ua: cut(b.ua, 220), gpu: cut(b.gpu, 140), mem: Number(b.mem) || 0, lite: !!b.lite, why: cut(b.why, 20), view: cut(b.view, 40), signedIn: !!b.signedIn };
      const key = `reports/${item.t.slice(0, 10)}`;
      await edit(key, (day) => (day.length < 400 ? [...day, item] : false), { init: () => [] });
      /* reports are only kept for 14 days, as the privacy page says; the first report of each day clears out older ones */
      if (!(await store().get(`reports-swept/${item.t.slice(0, 10)}`, { type: "text" }))) {
        await store().set(`reports-swept/${item.t.slice(0, 10)}`, "1");
        const edge = new Date(Date.now() - 14 * 864e5).toISOString().slice(0, 10);
        for (const pre of ["reports/", "reports-swept/"]) { const { blobs } = await store().list({ prefix: pre }); for (const x of blobs) if (x.key.slice(pre.length) < edge) await store().delete(x.key); }
      }
      return json({ ok: true });
    }

    const me = await sessionUser(req);

    if (path === "me") {
      if (!me) return fail(401, "Please sign in.");
      if (m === "DELETE") {
        const b = await jsonBody(req);
        if (locked(me)) return fail(429, locked(me));
        if (hashPass(String(b.passcode || ""), me.salt) !== me.hash) { await failTry(me); return fail(401, "That passcode isn't right."); }
        if (isAdmin(me.u)) return fail(400, "You're the admin, so your account can't be deleted from here.");
        await store().delete(`csv/${me.u}`); await store().delete(`undo/${me.u}`); await store().delete(`users/${me.u}`); await store().delete(`inbox/${me.u}`);
        await dropFeedback(me.u);
        if (me.invite) await store().delete(`invites/${me.invite}`);
        const { blobs } = await store().list({ prefix: "aliases/" });
        await Promise.all(blobs.map(async (a) => { if ((await store().get(a.key, { type: "text" })) === me.u) await store().delete(a.key); }));
        await dropEverywhere(me.u);
        return json({ deleted: true });
      }
      if (m === "GET") { await ensureInvite(me); return json({ me: publicMe(me) }); }
      if (m === "PUT") {
        const b = await jsonBody(req);
        if (b.name != null) me.name = String(b.name).trim().slice(0, 40) || me.u;
        if (b.avatar != null) me.avatar = cleanAvatar(b.avatar);
        if (b.visibility != null) { const v = b.visibility === "group" ? "friends" : b.visibility; if (VIS.has(v)) me.visibility = v; }
        if (b.favourite !== undefined) me.favourite = cleanFav(b.favourite);
        if (b.pins !== undefined) me.pins = cleanPins(b.pins);
        if (typeof b.suggest === "boolean") me.suggest = b.suggest;
        let fresh = [];
        const add = b.badges !== undefined ? cleanBadges(b.badges) : null;
        const f = await editUser(me.u, (x) => {
          for (const k of ["name", "avatar", "visibility", "favourite", "pins", "suggest"]) if (me[k] !== undefined) x[k] = me[k];
          fresh = [];
          if (add) {
            const had = x.badges || {};
            fresh = Object.keys(add).filter((k) => !had[k]);
            /* the very first save fills in badges earned before badges existed, so that one stays quiet */
            if (!Object.keys(had).length) fresh = [];
            x.badges = { ...add, ...had }; if (Object.keys(x.badges).length > 200) x.badges = Object.fromEntries(Object.entries(x.badges).slice(0, 200));
          }
        });
        if (f) Object.assign(me, f);
        if (fresh.length) {
          const friends = (await Promise.all((me.friends || []).map(findUser))).filter((f) => f && canSee(me, f));
          for (const f of friends) await notify(f.u, { kind: "badges", by: mini(me), ids: fresh.slice(0, 20) }, true);
        }
        return json({ me: publicMe(me) });
      }
    }

    if (path === "recovery" && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      const b = await jsonBody(req);
      if (locked(me)) return fail(429, locked(me));
      if (hashPass(String(b.passcode || ""), me.salt) !== me.hash) { await failTry(me); return fail(401, "That passcode isn't right."); }
      const recovery = setPhrase(me); me.fails = 0; await saveUser(me, ["rec", "fails"]);
      return json({ me: publicMe(me), recovery });
    }

    if (path === "export" && m === "GET") {
      if (!me) return fail(401, "Please sign in.");
      const csv = (await store().get(`csv/${me.u}`, { type: "text" })) || "";
      const { salt, hash, rec, fails, lockUntil, v, ...profile } = me;
      return json({ exported: new Date().toISOString(), profile, birdsCsv: csv });
    }

    /* hide a bird Merlin got wrong: it disappears from your map and your friends', and your counts update */
    if (path === "hide" && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      const b = await jsonBody(req);
      const name = String(b.name || "").slice(0, 80);
      if (!name) return fail(400, "Which bird?");
      const csv = await store().get(`csv/${me.u}`, { type: "text" });
      const f = await editUser(me.u, (x) => {
        x.hidden = b.hide === false ? without(x.hidden, name) : withOne(x.hidden || [], name);
        if (csv && x.birds) x.birds = { ...x.birds, ...statsOf(visibleRows(x, toObjs(csv).objs), x.birds.privatePlaces || 0) };
      });
      if (f) Object.assign(me, f);
      return json({ me: publicMe(me) });
    }

    if (path === "username" && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      const b = await jsonBody(req);
      const nu = String(b.username || "").trim().toLowerCase();
      if (nu === me.u) return json({ token: tokenFor(me), me: publicMe(me) });
      if (!USERNAME.test(nu) || RESERVED.has(nu)) return fail(400, "Usernames are 2 to 20 letters, numbers, - or _.");
      if (await getUser(nu)) return fail(409, "That username is taken. Try another.");
      const taken = await store().get(`aliases/${nu}`, { type: "text" });
      if (taken && taken !== me.u) return fail(409, "That username is taken. Try another.");
      const old = me.u, wasAdmin = isAdmin(old);
      const csv = await store().get(`csv/${old}`, { type: "text" });
      me.u = nu; me.v = me.v || 1;
      if (!(await createUser(me))) { me.u = old; return fail(409, "That username is taken. Try another."); }
      if (csv) await store().set(`csv/${nu}`, csv);
      const ib = await store().get(`inbox/${old}`, { type: "json" }); if (ib) { await store().setJSON(`inbox/${nu}`, ib); await store().delete(`inbox/${old}`); }
      if (wasAdmin) { cfg.ADMIN_USER = nu; await store().setJSON("config/settings", cfg); }
      await store().set(`aliases/${old}`, nu);
      await store().delete(`aliases/${nu}`);
      if (me.invite) await store().set(`invites/${me.invite}`, nu);
      const swap = (arr) => (arr || []).map((v) => (v === old ? nu : v));
      await Promise.all((await allUsers()).filter((x) => x.u !== nu && x.u !== old).map((x) =>
        LISTS.some((k) => (x[k] || []).includes(old)) || x.invitedBy === old
          ? editUser(x.u, (y) => { for (const k of LISTS) y[k] = swap(y[k]); if (y.invitedBy === old) y.invitedBy = nu; })
          : null));
      const { blobs } = await store().list({ prefix: "aliases/" });
      await Promise.all(blobs.map(async (a) => { if ((await store().get(a.key, { type: "text" })) === old) await store().set(a.key, nu); }));
      await store().delete(`csv/${old}`); await store().delete(`undo/${old}`); await store().delete(`users/${old}`);
      const fb = await store().get("feedback/all", { type: "json" });
      if (fb && fb.some((x) => x.u === old)) await store().setJSON("feedback/all", fb.map((x) => (x.u === old ? { ...x, u: nu } : x)));
      return json({ token: tokenFor(me), me: publicMe(me) });
    }

    if (path === "passcode" && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      const b = await jsonBody(req);
      if (hashPass(String(b.old || ""), me.salt) !== me.hash) return fail(401, "Your current passcode isn't right.");
      if (String(b.passcode || "").length < 6) return fail(400, "Passcodes need at least 6 characters.");
      me.salt = crypto.randomBytes(16).toString("base64"); me.hash = hashPass(String(b.passcode), me.salt); me.v = (me.v || 1) + 1; me.mustChange = false;
      await saveUser(me, ["salt", "hash", "v", "mustChange"]);
      return json({ token: tokenFor(me), me: publicMe(me) });
    }

    /* undo the latest upload within 30 minutes: birds, badges it earned and the notes friends got go back to how they were */
    if (path === "birds/undo" && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      const b = await jsonBody(req), u = await store().get(`undo/${me.u}`, { type: "json" });
      if (!u || u.id !== b.id || Date.now() - Date.parse(u.t) > 30 * 60e3) return fail(410, "It's too late to undo that upload. You can still upload the right file with Start fresh in Settings.");
      if (u.prev) await store().set(`csv/${me.u}`, u.prev); else await store().delete(`csv/${me.u}`);
      const keep = u.badges || {}, gone = new Set(Object.keys(me.badges || {}).filter((k) => !(k in keep)));
      me.birds = u.birds || null; me.badges = keep;
      await saveUser(me, ["birds", "badges"]);
      await store().delete(`undo/${me.u}`);
      const fresh = new Set(u.fresh || []);
      for (const f of me.friends || []) {
        await edit(`inbox/${f}`, (box) => {
          let changed = false;
          box.items = (box.items || []).filter((x) => {
            if (!x.by || x.by.u !== me.u) return true;
            if (x.kind === "rare" && x.up === u.id) { changed = true; return false; }
            if (x.kind === "birds" && (x.ups || []).includes(u.id)) {
              changed = true; x.ups = x.ups.filter((i) => i !== u.id); x.added = (x.added || 0) - u.added;
              x.newSpecies = (x.newSpecies || []).filter((n) => !fresh.has(n));
              return x.ups.length > 0 && x.added > 0;
            }
            if (x.kind === "badges" && gone.size && (x.ids || []).some((i) => gone.has(i))) { changed = true; x.ids = x.ids.filter((i) => !gone.has(i)); return x.ids.length > 0; }
            return true;
          });
          return changed ? box : false;
        }, { init: null });
      }
      return json({ me: publicMe(me) });
    }

    if (path === "birds") {
      if (m === "GET") {
        const owner = await findUser(String(url.searchParams.get("u") || "").toLowerCase());
        if (!owner || !owner.birds) return fail(404, "No birds uploaded yet.");
        if (!canSee(owner, me)) return fail(403, owner.visibility === "private" ? "These birds are private." : "Sign in to see these birds.");
        const csv0 = await store().get(`csv/${owner.u}`, { type: "text" });
        if (!csv0) return fail(404, "No birds uploaded yet.");
        const csv = hideFromCsv(owner, csv0);
        return new Response(csv, { headers: { "content-type": "text/csv; charset=utf-8", "cache-control": "no-store" } });
      }
      if (!me) return fail(401, "Please sign in.");
      if (m === "POST") {
        const text = await readBody(req);
        if (text.length > 60e6) return fail(413, "That file is too big.");
        let res;
        try { res = cleanCSV(text); } catch (e) { return fail(400, e.message); }
        const replace = url.searchParams.get("mode") === "replace", clean = res;
        const upId = crypto.randomBytes(6).toString("base64url"), prevBirds = me.birds || null, prevBadges = { ...(me.badges || {}) };
        let prev = null, before = new Map();
        /* two uploads at once (two tabs, a double tap) both land: the second merges into the first */
        await edit(`csv/${me.u}`, (old) => {
          prev = old || null; before = prev ? speciesIn(prev) : new Map();
          if (prev && !replace) res = mergeCSV(prev, clean.csv, clean.stats.privatePlaces);
          else res = { csv: clean.csv, stats: { ...clean.stats, added: clean.stats.rows, newSpecies: [], replaced: true } };
          return res.csv;
        }, { text: true, init: "" });
        const after = speciesIn(res.csv), first = !prev, hid = new Set(me.hidden || []);
        const fresh = [...after.keys()].filter((n) => !before.has(n) && !hid.has(n));
        if (hid.size) res.stats = { ...res.stats, ...statsOf(visibleRows(me, toObjs(res.csv).objs), res.stats.privatePlaces || 0) };
        const rare = fresh.filter((n) => isRare(after.get(n)));
        res.stats.rare = rare;
        me.birds = { ...res.stats, updated: new Date().toISOString(), latest: latestLifer(toObjs(res.csv).objs, hid) };
        /* the counts always come from the file as it finally stands: if another upload landed meanwhile, count again */
        let used = res.csv;
        for (let k = 0; k < 4; k++) {
          await saveUser(me, ["birds"]);
          const now = await store().get(`csv/${me.u}`, { type: "text" });
          if (!now || now === used) break;
          used = now; const objs = toObjs(now).objs, h2 = new Set(me.hidden || []);
          me.birds = { ...me.birds, ...statsOf(visibleRows(me, objs), me.birds.privatePlaces || 0), latest: latestLifer(objs, h2) };
        }
        /* tell friends who can see these birds: one note per upload, plus a special one for rare finds */
        if (res.stats.added > 0 && fresh.length + (first ? 1 : 0) + res.stats.added > 0) {
          const friends = (await Promise.all((me.friends || []).map(findUser))).filter((f) => f && canSee(me, f));
          for (const f of friends) {
            await notify(f.u, { kind: "birds", by: mini(me), ups: [upId], added: res.stats.added, newSpecies: first ? [] : fresh.slice(0, 30), first, species: res.stats.species, places: res.stats.places }, true);
            if (rare.length) await notify(f.u, { kind: "rare", by: mini(me), up: upId, birds: rare.map((n) => ({ name: n, sci: after.get(n) })) });
          }
        }
        /* keep what was there before for 30 minutes, so this upload can be undone (say, someone else's file by mistake) */
        const changed = res.stats.replaced || res.stats.added > 0;
        if (changed) await store().setJSON(`undo/${me.u}`, { id: upId, t: new Date().toISOString(), prev, birds: prevBirds, badges: prevBadges, added: res.stats.added || 0, fresh });
        return json({ me: publicMe(me), stats: res.stats, undo: changed ? upId : "" });
      }
      if (m === "DELETE") {
        await store().delete(`csv/${me.u}`); await store().delete(`undo/${me.u}`);
        me.birds = null; await saveUser(me, ["birds"]);
        return json({ me: publicMe(me) });
      }
    }

    /* feedback from members: ideas, problems, anything else; it goes to Lee */
    /* a way for anyone, member or not, to reach Lee about their data or anything else. Visitors leave an email so he can reply.
       To stop floods, a scrambled form of the sender's internet address is counted for the day (never stored with the message). */
    if (path === "contact" && m === "POST") {
      const b = await jsonBody(req);
      if (b.website) return json({ ok: true });
      const kind = ["privacy", "question", "problem", "other"].includes(b.kind) ? b.kind : "other";
      const text = String(b.text || "").trim().slice(0, 1500);
      const email = String(b.email || "").trim().slice(0, 120);
      if (text.length < 3) return fail(400, "Write a few words first.");
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail(400, "Add an email address so Lee can reply.");
      const day = new Date().toISOString().slice(0, 10);
      const ip = (context && context.ip) || req.headers.get("x-nf-client-connection-ip") || "";
      const who = me ? "u:" + me.u : "ip:" + sha(day + ":" + ip + ":" + (cfg.SESSION_SECRET || "")).slice(0, 16);
      let over = false;
      await edit(`contact-rate/${day}`, (r) => { r.all = (r.all || 0) + 1; r[who] = (r[who] || 0) + 1; over = r.all > 60 || r[who] > 4; return r; }, { init: () => ({}) });
      if (over) return fail(429, "Thanks, Lee has your message. Please wait until tomorrow before sending another.");
      const old = new Date(Date.now() - 2 * 864e5).toISOString().slice(0, 10); await store().delete(`contact-rate/${old}`);
      const item = { id: crypto.randomBytes(6).toString("base64url"), t: new Date().toISOString(), u: me ? me.u : null, name: me ? me.name || me.u : "Visitor", kind, text, email, ua: "", view: "contact" };
      const yearAgo = new Date(Date.now() - 365 * 864e5).toISOString();
      await edit("feedback/all", (all) => [item, ...all.filter((x) => x.t > yearAgo)].slice(0, 300), { init: () => [] });
      const admin = env("ADMIN_USER").toLowerCase();
      if (admin && (!me || admin !== me.u)) await notify(admin, { kind: "feedback", by: me ? mini(me) : { u: "", name: "A visitor", avatar: null }, fk: kind, text: text.slice(0, 180) });
      return json({ ok: true });
    }

    if (path === "feedback" && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      const b = await jsonBody(req), kind = ["idea", "problem", "privacy", "other"].includes(b.kind) ? b.kind : "other";
      const text = String(b.text || "").trim().slice(0, 1500);
      if (text.length < 3) return fail(400, "Write a few words first.");
      const day = new Date().toISOString().slice(0, 10);
      let over = false;
      await editUser(me.u, (x) => { if (!x.fb || x.fb.d !== day) x.fb = { d: day, n: 0 }; if (x.fb.n >= 10) { over = true; return false; } x.fb.n++; });
      if (over) return fail(429, "That's a lot of feedback for one day. Thank you! Try again tomorrow.");
      const item = { id: crypto.randomBytes(6).toString("base64url"), t: new Date().toISOString(), u: me.u, name: me.name || me.u, kind, text, ua: b.device ? String(b.ua || "").slice(0, 220) : "", view: String(b.view || "").slice(0, 30) };
      /* feedback is kept for a year, then dropped */
      const yearAgo = new Date(Date.now() - 365 * 864e5).toISOString();
      await edit("feedback/all", (all) => [item, ...all.filter((x) => x.t > yearAgo)].slice(0, 300), { init: () => [] });
      const admin = env("ADMIN_USER").toLowerCase();
      if (admin && admin !== me.u) await notify(admin, { kind: "feedback", by: mini(me), fk: kind, text: text.slice(0, 180) });
      return json({ ok: true });
    }

    /* a quick reaction to a friend's news: it lands in their bell */
    if (path === "react" && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      const b = await jsonBody(req), e = String(b.e || "");
      if (!REACTIONS.includes(e)) return fail(400, "That reaction isn't one of the choices.");
      const box = await getInbox(me.u), item = box.items.find((x) => x.id === String(b.id || ""));
      if (!item || !item.by || !["birds", "rare", "badges", "joined"].includes(item.kind)) return fail(404, "That notification has gone.");
      const them = await findUser(item.by.u);
      if (!them || !isFriend(me, them)) return fail(403, "You can only react to friends.");
      let first = false;
      await edit(`inbox/${me.u}`, (bx) => { const it = (bx.items || []).find((x) => x.id === item.id); if (!it) return false; first = !it.reacted; it.reacted = e; });
      if (first) await notify(them.u, { kind: "react", by: mini(me), e, about: { kind: item.kind, ids: (item.ids || []).slice(0, 3), n: (item.ids || []).length, bird: item.kind === "rare" ? ((item.birds || [])[0] || {}).name || "" : "", added: item.added || 0 } });
      return json({ reacted: e });
    }

    /* an introduction you've answered (sent a request or said not now) stays answered on every device */
    if (path === "inbox/done" && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      const id = String((await jsonBody(req)).id || "");
      await edit(`inbox/${me.u}`, (bx) => { const it = (bx.items || []).find((x) => x.id === id); if (!it) return false; it.done = true; });
      return json({ ok: true });
    }
    if (path === "inbox") {
      if (!me) return fail(401, "Please sign in.");
      const box = await getInbox(me.u);
      if (m === "POST") { const read = new Date().toISOString(); await edit(`inbox/${me.u}`, (bx) => { bx.read = read; }, { init: () => ({ items: [], read: "" }) }); return json({ read, unread: 0 }); }
      return json({ items: box.items, read: box.read || "", unread: box.items.filter((x) => x.t > (box.read || "")).length });
    }

    if (path === "suggest" && m === "GET") {
      if (!me) return fail(401, "Please sign in.");
      return json({ people: await suggestionsFor(me), listed: me.suggest === true });
    }
    if (path === "suggest/hide" && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      const who = String((await jsonBody(req)).u || "").toLowerCase();
      if (!USERNAME.test(who)) return fail(400, "Who?");
      await editUser(me.u, (x) => { x.hideSug = withOne(x.hideSug || [], who).slice(-300); });
      return json({ ok: true });
    }
    if (path === "flock" && m === "GET") {
      const ownerU = env("ADMIN_USER").toLowerCase() || null;
      if (!me) {
        /* signed out: only the founder's public birds, so the site still has something to show */
        const o = ownerU && (await getUser(ownerU));
        return json({ owner: ownerU, me: null, members: o && visOf(o) === "public" ? [card(o, null)] : [], requests: { in: [], out: [] } });
      }
      await ensureInvite(me);
      /* the copy kept for Undo only lasts 30 minutes */
      const ud = await store().get(`undo/${me.u}`, { type: "json" }).catch(() => null);
      if (ud && Date.now() - Date.parse(ud.t) > 30 * 60e3) await store().delete(`undo/${me.u}`);
      const load = async (arr) => (await Promise.all((arr || []).map(findUser))).filter(Boolean);
      const [friends, rin, rout] = await Promise.all([load(me.friends), load(me.reqIn), load(me.reqOut)]);
      const members = [card(me, me), ...friends.filter((x) => x.u !== me.u).map((x) => card(x, me))];
      members.sort((a, b) => (b.owner - a.owner) || ((b.birds?.species || 0) - (a.birds?.species || 0)));
      return json({ owner: ownerU, me: publicMe(me), members, requests: { in: rin.map(mini), out: rout.map(mini) } });
    }

    if (path === "find" && m === "GET") {
      if (!me) return fail(401, "Please sign in.");
      const q = String(url.searchParams.get("u") || "").trim().toLowerCase().replace(/^@/, "");
      const x = USERNAME.test(q) ? await findUser(q) : null;
      if (!x) return fail(404, `No one is called @${q.slice(0, 20)} on BIRB. Check the spelling with them.`);
      return json({ user: mini(x), status: relation(me, x) });
    }

    if (path === "invite/new" && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      await ensureInvite(me, true);
      return json({ me: publicMe(me) });
    }

    if (path.startsWith("friends/") && m === "POST") {
      if (!me) return fail(401, "Please sign in.");
      const b = await jsonBody(req);
      const other = await findUser(String(b.u || "").trim().toLowerCase().replace(/^@/, ""));
      if (!other) return fail(404, "No one has that username.");
      if (other.u === me.u) return fail(400, "That's you.");
      lists(me); lists(other);
      const act = path.slice(8);
      let note = null;
      if (act === "request") {
        if (isFriend(me, other)) { /* already friends */ }
        else if (me.reqIn.includes(other.u)) { await befriendSafe(me, other); note = "accepted"; } /* they'd already asked you, so this counts as yes */
        else {
          if (!other.reqIn.includes(me.u)) note = "request";
          const fm = await editUser(me.u, (x) => { lists(x); x.reqOut = withOne(x.reqOut, other.u); });
          const fo = await editUser(other.u, (x) => { lists(x); x.reqIn = withOne(x.reqIn, me.u); });
          if (fm) Object.assign(me, fm); if (fo) Object.assign(other, fo);
        }
      } else if (act === "accept") {
        if (!me.reqIn.includes(other.u) && !isFriend(me, other)) return fail(400, "That request has been withdrawn.");
        if (!isFriend(me, other)) note = "accepted";
        await befriendSafe(me, other);
      } else if (act === "decline" || act === "cancel" || act === "remove") {
        /* declining, withdrawing and unfriending are all silent: nobody gets told */
        await unlinkSafe(me, other);
      } else return fail(404, "Not found.");
      if (note) await notify(other.u, { kind: note, by: mini(me) });
      return json({ status: relation(me, other), user: mini(other), me: publicMe(me) });
    }

    if (path.startsWith("admin/")) {
      if (!me || !isAdmin(me.u)) return fail(404, "Not found.");
      if (path === "admin/users" && m === "GET") {
        const users = await allUsers();
        return json({ users: users.map((x) => ({ ...card(x, me), birds: x.birds || null, joined: x.joined, locked: x.lockUntil > Date.now(), friend: isFriend(me, x), invitedBy: x.invitedBy || null, friendCount: (x.friends || []).length, suggest: typeof x.suggest === "boolean" ? x.suggest : null, via: x.via || null })), invite: envRaw("INVITE_CODE") || cfg.INVITE_CODE || "",
          codes: Object.entries(pubCodes()).map(([code, p]) => ({ code, on: !!p.on, cap: p.cap, used: p.used || 0, here: users.filter((x) => x.via === code).length })) });
      }
      if (path === "admin/introduce" && m === "POST") {
        const b = await jsonBody(req);
        const [x, y] = await Promise.all([findUser(String(b.a || "").toLowerCase()), findUser(String(b.b || "").toLowerCase())]);
        if (!x || !y) return fail(404, "Pick two members.");
        if (x.u === y.u) return fail(400, "Pick two different people.");
        if (isFriend(x, y)) return fail(400, `${x.name || x.u} and ${y.name || y.u} are already friends.`);
        const note = String(b.note || "").trim().slice(0, 140);
        const [mx, my] = [await matchOf(x), await matchOf(y)], hx = new Set(mx.sp), common = my.sp.filter((n) => hx.has(n)).length;
        const about = (o, mo) => ({ ...mini(o), species: o.birds ? o.birds.species : 0, county: mo.county, common });
        await notify(x.u, { kind: "intro", by: mini(me), other: about(y, my), note });
        await notify(y.u, { kind: "intro", by: mini(me), other: about(x, mx), note });
        return json({ ok: true });
      }
      /* dev only: made-up members with sample birds, so features have something to show */
      if (path === "admin/seed" && m === "POST") {
        if (LIVE) return fail(403, "Sample members are only for the dev copy.");
        const made = await seedSamples(me);
        return json({ made });
      }
      if (path === "admin/check" && m === "GET") return json(await audit(false));
      if (path === "admin/repair" && m === "POST") { await audit(true); return json(await audit(false)); }
      if (path === "admin/feedback" && m === "GET") return json({ feedback: (await store().get("feedback/all", { type: "json" })) || [] });
      if (path === "admin/reports" && m === "GET") {
        const out = [];
        for (let i = 0; i < 14; i++) { const d = new Date(Date.now() - i * 864e5).toISOString().slice(0, 10); const day = await store().get(`reports/${d}`, { type: "json" }); if (day) out.push(...day); }
        return json({ reports: out.sort((a, b) => (a.t < b.t ? 1 : -1)) });
      }
      if (path === "admin/code" && m === "POST") {
        const b = await jsonBody(req);
        const code = String(b.code || "").trim().toUpperCase();
        if (!pubCodes()[code]) return fail(404, "No such public code.");
        const cap = b.cap === undefined ? null : Math.round(Number(b.cap));
        if (cap !== null && !(cap >= 0 && cap <= 10000)) return fail(400, "The cap is a number from 0 to 10,000.");
        const p = await savePub(code, (x) => { if (typeof b.on === "boolean") x.on = b.on; if (cap !== null) x.cap = cap; });
        return json({ code, ...p });
      }
      if (path === "admin/invite" && m === "POST") {
        const b = await jsonBody(req);
        const code = String(b.code || "").trim().toUpperCase();
        if (!/^[A-Z0-9-]{6,32}$/.test(code)) return fail(400, "Invite codes are 6 to 32 letters, numbers or dashes.");
        cfg.INVITE_CODE = code; await store().setJSON("config/settings", cfg);
        return json({ invite: code });
      }
      const b = m === "POST" ? await jsonBody(req) : {};
      const target = await getUser(String(b.u || "").toLowerCase());
      if (!target) return fail(404, "No such member.");
      if (path === "admin/reset" && m === "POST") {
        const temp = crypto.randomBytes(5).toString("base64url").replace(/[-_]/g, "x").slice(0, 7);
        target.salt = crypto.randomBytes(16).toString("base64"); target.hash = hashPass(temp, target.salt);
        target.v = (target.v || 1) + 1; target.fails = 0; target.lockUntil = 0; target.mustChange = true;
        await saveUser(target, ["salt", "hash", "v", "fails", "lockUntil", "mustChange"]);
        return json({ u: target.u, temp });
      }
      if (path === "admin/remove" && m === "POST") {
        if (target.u === me.u) return fail(400, "You can't remove yourself.");
        await store().delete(`csv/${target.u}`); await store().delete(`undo/${target.u}`); await store().delete(`users/${target.u}`); await store().delete(`inbox/${target.u}`);
        await dropFeedback(target.u);
        if (target.invite) await store().delete(`invites/${target.invite}`);
        await dropEverywhere(target.u);
        return json({ removed: target.u });
      }
    }
    return fail(404, "Not found.");
  } catch (e) {
    console.error(e);
    return fail(500, "Something went wrong on the server. Try again.");
  }
};

export { cleanCSV };
