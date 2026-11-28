// Runs on every page: checks the site itself and links the user hovers.
(async () => {
  const { mine, ignored, lang } = await SHB.load();
  const P = SHB.protectedList(mine);
  const L = SHB.T[lang] || SHB.T.en;
  const host = location.hostname;
  let r = Shabeeh.analyze(host, P, SHB.ALLOW);
  if (!r.official) {
    const info = await SHB.ask({ type: "enrich", host });   // phishing lists + domain age
    if (info) r = Shabeeh.enrich(r, info);
  }

  chrome.runtime.sendMessage({ type: "result", level: SHB.levelOf(r), score: r.score });

  // ---- 1) Warning banner for the current site -----------------------------
  if (!r.official && r.score >= 30 && !ignored.includes(host)) showBanner(r);

  function showBanner(res) {
    const hostEl = document.createElement("div");
    hostEl.id = "shabeeh-banner";
    const root = hostEl.attachShadow({ mode: "closed" });
    const danger = res.level === "HIGH";
    const target = res.target;
    const reasons = res.findings.slice(0, 3).map(f => (L.find[f.kind] || [f.kind])[0]).join(" · ");
    root.innerHTML = `<style>
      .bar{all:initial;position:fixed;inset:0 0 auto 0;z-index:2147483647;display:flex;flex-wrap:wrap;gap:10px 16px;align-items:center;
        padding:12px 16px;font:15px/1.5 system-ui,"Segoe UI",Tahoma,sans-serif;color:#fff;direction:${L.dir};
        background:${danger ? "#b3261e" : "#b45f06"};box-shadow:0 4px 16px rgba(0,0,0,.35)}
      .txt{flex:1 1 320px;min-width:0}
      b{font-weight:700;display:block;font-size:16px}
      small{opacity:.9}
      button{all:initial;font:600 14px system-ui,"Segoe UI",Tahoma,sans-serif;cursor:pointer;border-radius:8px;padding:9px 14px;
        background:#fff;color:#0b1433;min-height:20px}
      button.ghost{background:transparent;color:#fff;border:1px solid rgba(255,255,255,.7)}
      button:focus-visible{outline:2px solid #fff;outline-offset:2px}
    </style>
    <div class="bar" role="alert">
      <div class="txt"><b>🛡 ${SHB.esc(L.bannerTitle)}: ${SHB.esc(L.levels[res.level])} (${res.score}/100)</b>
        <span>${target ? SHB.esc(L.imitates(target)) : ""}</span> <small>${SHB.esc(reasons)}</small></div>
      ${target ? `<button id="real">${SHB.esc(L.goReal(target))}</button>` : ""}
      <button class="ghost" id="ign">${SHB.esc(L.ignore)}</button>
      <button class="ghost" id="x" aria-label="${SHB.esc(L.close)}">✕</button>
    </div>`;
    document.documentElement.appendChild(hostEl);
    const real = root.getElementById("real");
    if (real) real.addEventListener("click", () => { location.href = "https://" + target; });
    root.getElementById("x").addEventListener("click", () => hostEl.remove());
    root.getElementById("ign").addEventListener("click", async () => {
      const s = await SHB.load();
      chrome.storage.local.set({ ignored: [...new Set([...s.ignored, host])] });
      hostEl.remove();
    });
  }

  // ---- 2) Hover warnings on links --------------------------------------------
  const cache = new Map();
  let tip = null;
  function linkResult(href) {
    if (!cache.has(href)) {
      let res = null;
      try {
        const u = new URL(href);
        if ((u.protocol === "http:" || u.protocol === "https:") && u.hostname !== host) {
          res = Shabeeh.analyze(href, P, SHB.ALLOW);
        }
      } catch (e) { res = null; }
      cache.set(href, res);
    }
    return cache.get(href);
  }
  function hideTip() { if (tip) { tip.remove(); tip = null; } }
  document.addEventListener("mouseover", e => {
    const a = e.target.closest && e.target.closest("a[href]");
    if (!a) return;
    let res = linkResult(a.href);
    if (!res || res.official) return;
    if (res.score < 60 && !res.listChecked) {
      res.listChecked = true;
      SHB.ask({ type: "enrich", host: res.unicode, age: false }).then(info => {
        if (info && info.listed) { const e = Shabeeh.enrich(res, info); e.listChecked = true; cache.set(a.href, e); if (a.matches(":hover")) a.dispatchEvent(new MouseEvent("mouseover", { bubbles: true })); }
      });
      return;
    }
    if (res.score < 60) return;
    hideTip();
    tip = document.createElement("div");
    const box = a.getBoundingClientRect();
    tip.textContent = res.target ? L.linkWarn(res.target) : L.linkWarnNo;
    tip.setAttribute("style", `all:initial;position:fixed;z-index:2147483647;left:${Math.max(8, box.left)}px;top:${box.bottom + 6}px;
      background:#b3261e;color:#fff;font:600 13px system-ui,"Segoe UI",Tahoma,sans-serif;padding:6px 10px;border-radius:6px;
      box-shadow:0 2px 8px rgba(0,0,0,.3);direction:${L.dir};pointer-events:none`);
    document.documentElement.appendChild(tip);
    a.addEventListener("mouseleave", hideTip, { once: true });
  }, true);
  window.addEventListener("scroll", hideTip, { passive: true });
})();
