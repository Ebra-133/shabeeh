// Gmail: when an email is opened, check it and show a warning above it.
// Gmail does not expose the raw headers in the page, so we rebuild a small
// message from what is visible: sender name + address, subject, body HTML.
(async () => {
  const { mine, lang } = await SHB.load();
  const P = SHB.protectedList(mine);
  const L = SHB.T[lang] || SHB.T.en;
  const DONE = "data-shabeeh";

  function rebuild(bodyEl) {
    const msg = bodyEl.closest(".gs, .adn, [role=listitem]") || document;
    const sender = msg.querySelector("span.gD[email], span[email][name]");
    const subject = (document.querySelector("h2.hP") || {}).textContent || "";
    if (!sender) return null;
    const name = (sender.getAttribute("name") || sender.textContent || "").replace(/["\r\n]/g, " ").trim();
    const email = (sender.getAttribute("email") || "").trim();
    return `From: "${name}" <${email}>\nSubject: ${subject.replace(/[\r\n]+/g, " ")}\n` +
           `Content-Type: text/html; charset=utf-8\n\n${bodyEl.innerHTML}`;
  }

  // Built with DOM calls only: Gmail enforces Trusted Types, which blocks innerHTML.
  function el(tag, text, cls) {
    const e = document.createElement(tag);
    if (text) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  }
  function warn(bodyEl, r) {
    const box = el("div", "", "shabeeh-mail");
    const root = box.attachShadow({ mode: "closed" });
    const style = el("style");
    style.textContent = `.w{all:initial;display:block;margin:0 0 14px;padding:12px 16px;border-radius:10px;direction:${L.dir};
      font:14px/1.55 system-ui,"Segoe UI",Tahoma,sans-serif;color:#fff;background:${r.level === "HIGH" ? "#b3261e" : "#b45f06"}}
      h4{all:initial;display:block;font:700 15px system-ui,"Segoe UI",Tahoma,sans-serif;color:#fff;margin-bottom:4px}
      ul{margin:6px 0 0;padding-inline-start:20px} li{margin:2px 0} b{font-weight:700} small{opacity:.85}`;
    const w = el("div", "", "w");
    w.setAttribute("role", "alert");
    w.append(el("h4", `🛡 ${L.mailTitle}: ${L.levels[r.level]} (${r.score}/100)`));
    if (r.target) w.append(el("div", L.mailImitates(r.target)));
    const ul = el("ul");
    for (const f of r.findings.slice(0, 4)) {
      const [title, fn] = L.mfind[f.kind] || [f.kind, () => ""];
      const li = el("li");
      li.append(el("b", title + ": "), document.createTextNode(fn(f.info)));
      ul.append(li);
    }
    w.append(ul, el("small", L.mailNote));
    root.append(style, w);
    bodyEl.parentNode.insertBefore(box, bodyEl);
  }

  function scan() {
    for (const bodyEl of document.querySelectorAll("div.a3s:not([" + DONE + "])")) {
      bodyEl.setAttribute(DONE, "1");
      const raw = rebuild(bodyEl);
      if (!raw) continue;
      const r = ShabeehEmail.analyzeEmail(raw, P, SHB.ALLOW);
      if (r.score >= 30) warn(bodyEl, r);
    }
  }

  let timer = null;
  new MutationObserver(() => { clearTimeout(timer); timer = setTimeout(scan, 400); })
    .observe(document.body, { childList: true, subtree: true });
  scan();
})();
