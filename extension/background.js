// Background: toolbar badge, phishing-list downloads and domain-age lookups.
importScripts("engine.js", "online.js");

const FEEDS = [
  "https://raw.githubusercontent.com/Ebra-133/shabeeh/main/docs/feeds/phishing-domains.txt", // phishunt.io mirror (CC0)
  "https://openphish.com/feed.txt"                                                           // OpenPhish community feed
];
const FEED_EVERY_MIN = 360;          // refresh lists every 6 hours
const AGE_CACHE_DAYS = 7;
const BADGE = {
  HIGH: { text: "!", color: "#e8452c" },
  MEDIUM: { text: "?", color: "#f29a3a" },
  OFFICIAL: { text: "✓", color: "#2a9da3" }
};

let listSet = null;
const settings = () => new Promise(r => chrome.storage.local.get({ onlineAge: true, onlineLists: true }, r));

async function refreshFeeds() {
  const { onlineLists } = await settings();
  if (!onlineLists) return;
  const merged = new Set();
  let ok = 0;
  for (const url of FEEDS) {
    try {
      const r = await fetch(url, { cache: "no-store" });
      if (!r.ok) continue;
      for (const d of ShabeehOnline.parseFeed(await r.text())) merged.add(d);
      ok++;
    } catch (e) { /* keep going with the other feed */ }
  }
  if (ok) {
    listSet = merged;
    await chrome.storage.local.set({ blocklist: [...merged], blocklistAt: Date.now() });
  }
}
async function getList() {
  if (listSet) return listSet;
  const { blocklist = [], blocklistAt = 0 } = await chrome.storage.local.get(["blocklist", "blocklistAt"]);
  listSet = new Set(blocklist);
  if (Date.now() - blocklistAt > FEED_EVERY_MIN * 60000) refreshFeeds();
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
  if (msg.type === "refreshFeeds") { refreshFeeds().then(() => getList()).then(l => reply({ size: l.size })); return true; }
});

chrome.runtime.onInstalled.addListener(() => { refreshFeeds(); chrome.alarms.create("feeds", { periodInMinutes: FEED_EVERY_MIN }); });
chrome.runtime.onStartup.addListener(() => getList());
chrome.alarms.onAlarm.addListener(a => { if (a.name === "feeds") refreshFeeds(); });
