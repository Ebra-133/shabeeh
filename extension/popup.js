{
const L = SHB.t, esc = SHB.esc;
const COLOR = {HIGH: "var(--high)", MEDIUM: "var(--mid)", LOW: "var(--low)", NONE: "var(--safe)", OFFICIAL: "var(--safe)"};
document.documentElement.dir = L.dir;
document.documentElement.lang = SHB.lang;
document.getElementById("title").textContent = SHB.lang === "ar" ? "شبيه" : "Shabeeh";
document.getElementById("lSite").textContent = L.thisSite;
document.getElementById("lCheck").textContent = L.check;
document.getElementById("lProt").textContent = L.protect;
document.getElementById("go").textContent = L.checkBtn;
document.getElementById("addBtn").textContent = L.add;
document.getElementById("foot").textContent = L.footer;

let P = [];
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
  const { mine } = await SHB.load();
  P = SHB.protectedList(mine);
  document.getElementById("chips").innerHTML = [...SHB.BASE, ...mine].map(d => `<span dir="auto">${esc(d)}</span>`).join("");
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let html = `<div class="card">${esc(L.noSite)}</div>`;
  try {
    const u = new URL(tab.url);
    if (u.protocol === "http:" || u.protocol === "https:") html = card(Shabeeh.analyze(u.hostname, P, SHB.ALLOW));
  } catch (e) {}
  document.getElementById("site").innerHTML = html;
}
function check() {
  const v = document.getElementById("q").value.trim();
  const found = v ? Shabeeh.extract(v) : [];
  document.getElementById("out").innerHTML = found.map(d => card(Shabeeh.analyze(d, P, SHB.ALLOW))).join("");
}
document.getElementById("go").addEventListener("click", check);
document.getElementById("q").addEventListener("keydown", e => { if (e.key === "Enter") check(); });
document.getElementById("addBtn").addEventListener("click", async () => {
  const v = Shabeeh.toUnicode(document.getElementById("add").value || "");
  const { mine } = await SHB.load();
  if (v.includes(".") && !mine.includes(v)) await chrome.storage.local.set({ mine: [...mine, v] });
  document.getElementById("add").value = "";
  refresh();
});
refresh();
}
