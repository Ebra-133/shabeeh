{
const esc = SHB.esc;
const COLOR = {HIGH: "var(--high)", MEDIUM: "var(--mid)", LOW: "var(--low)", NONE: "var(--safe)", OFFICIAL: "var(--safe)"};
let lang = "en", L = SHB.T.en, P = [];
const $ = id => document.getElementById(id);

function applyTexts() {
  document.documentElement.dir = L.dir;
  document.documentElement.lang = lang;
  $("title").textContent = lang === "ar" ? "شبيه" : "Shabeeh";
  $("lang").textContent = lang === "ar" ? "English" : "العربية";
  $("lSite").textContent = L.thisSite;
  $("lCheck").textContent = L.check;
  $("lProt").textContent = L.protect;
  $("go").textContent = L.checkBtn;
  $("addBtn").textContent = L.add;
  $("foot").textContent = L.footer;
  $("fullMail").textContent = L.fullMail;
  $("lSet").textContent = L.settings;
  $("tAge").textContent = L.setAge;
  $("tLists").textContent = L.setLists;
}
function card(r) {
  const key = SHB.levelOf(r);
  const reasons = r.findings.map(f => {
    const [title, fn] = L.find[f.kind] || [f.kind, () => ""];
    return `<li><span class="pts">+${f.pts}</span><div>${esc(title)}<em>${esc(fn(f.info))}</em></div></li>`;
  }).join("");
  const tgt = r.target ? ` · ${esc(r.target)}` : "";
  return `<div class="card"><div class="top"><div class="score" style="color:${COLOR[key]}">${r.score}<small>/100</small></div>
    <div><div class="lvl" style="color:${COLOR[key]}">${esc(L.levels[key])}</div></div></div>
    <div class="host" dir="auto">${esc(r.unicode)}${tgt}</div>${reasons ? `<ul>${reasons}</ul>` : ""}</div>`;
}
async function refresh() {
  const s = await SHB.load();
  lang = SHB.T[s.lang] ? s.lang : "en";
  L = SHB.T[lang];
  applyTexts();
  P = SHB.protectedList(s.mine);
  $("chips").innerHTML = [...SHB.BASE, ...s.mine].map(d => `<span dir="auto">${esc(d)}</span>`).join("");
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const st = await new Promise(r => chrome.storage.local.get({ onlineAge: true, onlineLists: true, blocklistSize: 0, feedTimes: {} }, r));
  $("sAge").checked = st.onlineAge;
  $("sLists").checked = st.onlineLists;
  const newest = Math.max(0, ...Object.values(st.feedTimes));
  const mins = newest ? Math.max(0, Math.round((Date.now() - newest) / 60000)) : null;
  $("lCount").textContent = st.onlineLists && st.blocklistSize ? L.listCount(st.blocklistSize) + (mins != null ? " · " + L.updated(mins) : "") : "";
  let html = `<div class="card">${esc(L.noSite)}</div>`;
  $("onl").innerHTML = "";
  let host = null;
  try {
    const u = new URL(tab.url);
    if (u.protocol === "http:" || u.protocol === "https:") host = u.hostname;
  } catch (e) {}
  if (host) {
    const base = Shabeeh.analyze(host, P, SHB.ALLOW);
    html = card(base);
    if (!base.official) {
      $("onl").textContent = L.oWait;
      SHB.ask({ type: "enrich", host }).then(info => {
        if (!info) { $("onl").textContent = ""; return; }
        $("site").innerHTML = card(Shabeeh.enrich(base, info));
        const age = !info.ageOn ? L.oOff : info.ageDays != null ? L.oDays(info.ageDays, info.created) : L.oUnknown;
        const lst = !info.listsOn ? L.oOff : info.listed ? L.oListed : L.oClean;
        $("onl").innerHTML = `<span>${esc(L.oAge)}: <b class="${info.ageDays != null && info.ageDays < 90 ? "bad" : ""}">${esc(age)}</b></span>
          <span>${esc(L.oList)}: <b class="${info.listed ? "bad" : info.listsOn ? "ok" : ""}">${esc(lst)}</b></span>`;
      });
    }
  }
  $("site").innerHTML = html;
  check();
}
function check() {
  const v = $("q").value.trim();
  const found = v ? Shabeeh.extract(v) : [];
  $("out").innerHTML = found.map(d => card(Shabeeh.analyze(d, P, SHB.ALLOW))).join("");
}
$("lang").addEventListener("click", async () => {
  await chrome.storage.local.set({ lang: lang === "ar" ? "en" : "ar" });
  refresh();
});
$("sAge").addEventListener("change", async e => { await chrome.storage.local.set({ onlineAge: e.target.checked }); refresh(); });
$("sLists").addEventListener("change", async e => {
  await chrome.storage.local.set({ onlineLists: e.target.checked });
  if (e.target.checked) await SHB.ask({ type: "refreshFeeds" });
  refresh();
});
$("go").addEventListener("click", check);
$("q").addEventListener("keydown", e => { if (e.key === "Enter") check(); });
$("addBtn").addEventListener("click", async () => {
  const v = Shabeeh.toUnicode($("add").value || "");
  const { mine } = await SHB.load();
  if (v.includes(".") && !mine.includes(v)) await chrome.storage.local.set({ mine: [...mine, v] });
  $("add").value = "";
  refresh();
});
refresh();
}
