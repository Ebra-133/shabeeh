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
  let html = `<div class="card">${esc(L.noSite)}</div>`;
  try {
    const u = new URL(tab.url);
    if (u.protocol === "http:" || u.protocol === "https:") html = card(Shabeeh.analyze(u.hostname, P, SHB.ALLOW));
  } catch (e) {}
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
