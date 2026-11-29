// Background: toolbar badge, phishing-list downloads and domain-age lookups.
importScripts("engine.js", "online.js");

// Each feed is refreshed on its own schedule and stored separately.
const FEEDS = [
  { id: "mirror", every: 60,  url: "https://raw.githubusercontent.com/Ebra-133/shabeeh/main/docs/feeds/phishing-domains.txt" },        // phishunt.io, hourly (CC0)
  { id: "openphish", every: 720, url: "https://openphish.com/feed.txt" },                                                               // OpenPhish community, 12 h
  { id: "phishdb", every: 720, url: "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt" } // Phishing.Database (MIT)
];
const CHECK_EVERY_MIN = 60;
const AGE_CACHE_DAYS = 7;
const BADGE = {
  HIGH: { text: "!", color: "#e8452c" },
  MEDIUM: { text: "?", color: "#f29a3a" },
  OFFICIAL: { text: "✓", color: "#2a9da3" }
};

let listSet = null;
const settings = () => new Promise(r => chrome.storage.local.get({ onlineAge: true, onlineLists: true }, r));

async function refreshFeeds(force = false) {
  const { onlineLists } = await settings();
  if (!onlineLists) return;
  const { feedTimes = {} } = await chrome.storage.local.get("feedTimes");
  let changed = false;
  for (const f of FEEDS) {
    if (!force && Date.now() - (feedTimes[f.id] || 0) < f.every * 60000) continue;
    try {
      const r = await fetch(f.url, { cache: "no-store" });
      if (!r.ok) continue;
      const list = [...ShabeehOnline.parseFeed(await r.text())];
      if (!list.length) continue;
      feedTimes[f.id] = Date.now();
      await chrome.storage.local.set({ ["feed_" + f.id]: list, feedTimes });
      changed = true;
    } catch (e) { /* keep the previous copy of this feed */ }
  }
  if (changed || !listSet) await rebuild();
}
async function rebuild() {
  const keys = FEEDS.map(f => "feed_" + f.id);
  const got = await chrome.storage.local.get(keys);
  const merged = new Set();
  for (const k of keys) for (const d of got[k] || []) merged.add(d);
  listSet = merged;
  await chrome.storage.local.set({ blocklistSize: merged.size, blocklistAt: Date.now() });
}
async function getList() {
  if (!listSet) await rebuild();
  return listSet;
}
async function age(host) {
  const p = Shabeeh.splitDomain(Shabeeh.toUnicode(host));
  const reg = p.suffix ? p.core + "." + p.suffix : p.core;
  const { ages = {} } = await chrome.storage.local.get("ages");
  const hit = ages[reg];
  if (hit && Date.now() - hit.at < AGE_CACHE_DAYS * 86400000) return hit.v;
  const v = await ShabeehOnline.ageDays(reg);
  ages[reg] = { v, at: Date.now() };
  const keys = Object.keys(ages);
  if (keys.length > 500) for (const k of keys.slice(0, keys.length - 500)) delete ages[k];
  await chrome.storage.local.set({ ages });
  return v;
}
async function enrichInfo(host, wantAge) {
  const s = await settings();
  const list = s.onlineLists ? await getList() : null;
  const a = s.onlineAge && wantAge ? await age(host).catch(() => null) : null;
  return { listed: list ? Shabeeh.isListed(host, list) : false, listOk: !!(list && list.size), listSize: list ? list.size : 0,
           ageDays: a ? a.days : null, created: a ? a.created : null, ageOn: s.onlineAge, listsOn: s.onlineLists };
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type === "result" && sender.tab) {
    const b = BADGE[msg.level];
    chrome.action.setBadgeText({ tabId: sender.tab.id, text: b ? b.text : "" });
    if (b) chrome.action.setBadgeBackgroundColor({ tabId: sender.tab.id, color: b.color });
    return;
  }
  if (msg.type === "enrich") { enrichInfo(msg.host, msg.age !== false).then(reply); return true; }
  if (msg.type === "refreshFeeds") { refreshFeeds(true).then(() => getList()).then(l => reply({ size: l.size })); return true; }
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.remove("blocklist");   // old single-list format (v0.7)
  refreshFeeds(true);
  chrome.alarms.create("feeds", { periodInMinutes: CHECK_EVERY_MIN });
});
chrome.runtime.onStartup.addListener(() => refreshFeeds());
chrome.alarms.onAlarm.addListener(a => { if (a.name === "feeds") refreshFeeds(); });
