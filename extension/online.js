// Optional online checks for the website (mirrors shabeeh/online.py).
// - Phishing list: downloaded once and matched locally (nothing is sent).
// - Domain age: RDAP lookup; only the registrable domain name is sent.
const ShabeehOnline = (() => {
  const FEEDS = [
    "https://raw.githubusercontent.com/Ebra-133/shabeeh/main/docs/feeds/phishing-domains.txt",                    // phishunt.io mirror, hourly (CC0)
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"   // Phishing.Database (MIT)
  ];
  const BOOTSTRAP = "https://data.iana.org/rdap/dns.json";
  let listPromise = null, bootPromise = null;
  const ages = new Map();

  function parseFeed(text) {
    const out = new Set();
    for (let line of text.split(/\r?\n/)) {
      line = line.split("#")[0].trim();
      if (!line) continue;
      let t = line.split(/\s+/).pop().replace(/^[a-z]+:\/\//i, "").split("/")[0].split(":")[0].toLowerCase().replace(/^\.+|\.+$/g, "");
      if (t.startsWith("www.")) t = t.slice(4);
      if (t.includes(".") && !/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) out.add(Shabeeh.toUnicode(t));
    }
    return out;
  }
  async function get(url, ms = 9000) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), ms);
    try {
      const r = await fetch(url, { signal: ctl.signal, headers: { Accept: "application/rdap+json, application/json, text/plain" } });
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r;
    } finally { clearTimeout(timer); }
  }
  // Download every feed in parallel and merge; a feed that fails is skipped.
  function blocklist(urls = FEEDS) {
    if (!listPromise) listPromise = Promise.all(urls.map(u => get(u, 30000).then(r => r.text()).then(parseFeed).catch(() => null)))
      .then(sets => {
        const ok = sets.filter(Boolean);
        if (!ok.length) { listPromise = null; return null; }
        const all = new Set();
        for (const s of ok) for (const d of s) all.add(d);
        return all;
      });
    return listPromise;
  }
  function registered(rdap) {
    const ev = (rdap.events || []).find(e => e.eventAction === "registration" && e.eventDate);
    const d = ev ? new Date(ev.eventDate) : null;
    return d && !isNaN(d) ? d : null;
  }
  async function rdapBase(tld) {
    if (!bootPromise) bootPromise = get(BOOTSTRAP).then(r => r.json()).then(j => {
      const map = {};
      for (const [tlds, urls] of j.services || []) {
        const base = (urls.find(u => u.startsWith("https://")) || urls[0]).replace(/\/?$/, "/");
        for (const t of tlds) map[t.toLowerCase()] = base;
      }
      return map;
    }).catch(() => ({}));
    return (await bootPromise)[tld];
  }
  // Days since registration, or null when unknown (some ccTLDs have no RDAP).
  async function ageDays(domain, now = new Date()) {
    const p = Shabeeh.splitDomain(Shabeeh.toUnicode(domain));
    const reg = p.suffix ? p.core + "." + p.suffix : p.core;
    if (ages.has(reg)) return ages.get(reg);
    const job = (async () => {
      let ascii;
      try { ascii = new URL("http://" + reg).hostname; } catch (e) { return null; }
      const urls = [];
      const base = await rdapBase(ascii.split(".").pop());
      if (base) urls.push(base + "domain/" + ascii);
      urls.push("https://rdap.org/domain/" + ascii);
      for (const u of urls) {
        try {
          const d = registered(await (await get(u)).json());
          if (d) return { days: Math.max(0, Math.floor((now - d) / 86400000)), created: d.toISOString().slice(0, 10) };
        } catch (e) { /* try the next server */ }
      }
      return null;
    })();
    ages.set(reg, job);
    return job;
  }
  // Everything the page needs for one result.
  async function lookup(host) {
    const [list, age] = await Promise.all([blocklist(), ageDays(host)]);
    return { listed: list ? Shabeeh.isListed(host, list) : false, listOk: !!list, listSize: list ? list.size : 0,
             ageDays: age ? age.days : null, created: age ? age.created : null };
  }
  return { lookup, parseFeed, ageDays, blocklist };
})();
if (typeof module !== "undefined") module.exports = ShabeehOnline;
