// Shabeeh phishing-email analyzer - JavaScript port of shabeeh/email_check.py
// Needs engine.js (Shabeeh) loaded first. Everything runs locally.
const ShabeehEmail = (() => {
  const S = Shabeeh;
  const FREEMAIL = new Set(["gmail.com","googlemail.com","outlook.com","hotmail.com","live.com","yahoo.com","icloud.com","aol.com","proton.me","protonmail.com","gmx.com","mail.com","yandex.com","mail.ru"]);
  const PRESSURE = ["urgent","immediately","suspended","verify your account","confirm your","24 hours","48 hours","password","unusual activity","locked","limited","update your","final notice","act now",
    "عاجل","فورا","فوراً","تم إيقاف","موقوف","تعليق","خلال 24 ساعة","تحديث بياناتك","تأكيد","كلمة المرور","الرقم السري","نشاط غير معتاد","سيتم إغلاق"];
  const BAD_EXT = { exe: 40, scr: 40, js: 40, vbs: 40, bat: 40, cmd: 40, hta: 40, jar: 40, msi: 40, lnk: 40, iso: 40, img: 40, html: 35, htm: 35, zip: 15, rar: 15, "7z": 15 };

  // ---- decoding helpers ----------------------------------------------------
  const strToBytes = s => { const out = []; for (const ch of s) { const c = ch.codePointAt(0); if (c < 256) out.push(c); else out.push(...new TextEncoder().encode(ch)); } return new Uint8Array(out); };
  const decodeBytes = (bytes, charset) => { try { return new TextDecoder((charset || "utf-8").toLowerCase()).decode(bytes); } catch (e) { return new TextDecoder("utf-8").decode(bytes); } };
  const b64 = s => { try { return strToBytes(atob(s.replace(/[^A-Za-z0-9+/=]/g, ""))); } catch (e) { return new Uint8Array(); } };
  const qp = (s, header) => { if (header) s = s.replace(/_/g, " "); s = s.replace(/=\r?\n/g, ""); return strToBytes(s.replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))); };
  const decodeWords = s => s.replace(/\?=\s+=\?/g, "?==?").replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (_, cs, enc, txt) => decodeBytes(enc.toUpperCase() === "B" ? b64(txt) : qp(txt, true), cs));
  const entities = s => s.replace(/&nbsp;/g, " ").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n)).replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16))).replace(/&amp;/g, "&");
  const stripHtml = h => entities(h.replace(/<(style|script)\b[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();

  function parseHeaders(block) {
    const H = {}; let last = null;
    for (const line of block.split(/\r?\n/)) {
      if (/^[ \t]/.test(line) && last) { H[last][H[last].length - 1] += " " + line.trim(); continue; }
      const m = line.match(/^([A-Za-z0-9-]+):\s?(.*)$/);
      if (m) { last = m[1].toLowerCase(); (H[last] = H[last] || []).push(m[2]); }
    }
    return H;
  }
  const param = (v, name) => { const m = (v || "").match(new RegExp(name + `\\*?=\\s*"?([^";]+)"?`, "i")); return m ? m[1].trim() : ""; };
  const splitMsg = raw => { const m = raw.match(/\r?\n\r?\n/); return m ? [raw.slice(0, m.index), raw.slice(m.index + m[0].length)] : [raw, ""]; };

  // Walk the MIME tree, collecting text, html and attachment names.
  function walk(headers, body, acc) {
    const ct = (headers["content-type"] || ["text/plain"])[0];
    const type = ct.split(";")[0].trim().toLowerCase();
    const disp = (headers["content-disposition"] || [""])[0];
    const fname = decodeWords(param(disp, "filename") || param(ct, "name"));
    if (type.startsWith("multipart/")) {
      const boundary = param(ct, "boundary");
      if (!boundary) return;
      const parts = body.split("--" + boundary);
      for (const part of parts.slice(1)) {
        if (part.startsWith("--")) break;
        const [h, b] = splitMsg(part.replace(/^\r?\n/, ""));
        walk(parseHeaders(h), b, acc);
      }
      return;
    }
    if (fname || /^attachment/i.test(disp)) { acc.attachments.push(fname || "(unnamed)"); return; }
    const cte = ((headers["content-transfer-encoding"] || [""])[0]).trim().toLowerCase();
    const charset = param(ct, "charset") || "utf-8";
    let text = body;
    if (cte === "base64") text = decodeBytes(b64(body), charset);
    else if (cte === "quoted-printable") text = decodeBytes(qp(body, false), charset);
    if (type === "text/html") acc.html.push(text); else if (type === "text/plain") acc.text.push(text);
  }

  function parse(raw) {
    raw = raw.replace(/^﻿/, "");
    const firstLine = raw.trimStart().split(/\r?\n/)[0] || "";
    const hasHeaders = /^[A-Za-z0-9-]+:\s/.test(firstLine);
    const acc = { text: [], html: [], attachments: [] };
    let H = {};
    if (hasHeaders) { const [h, b] = splitMsg(raw.trimStart()); H = parseHeaders(h); walk(H, b, acc); }
    else acc.text.push(raw);
    if (!H.from) H = hasHeaders ? H : {};
    return { H, hasHeaders: !!H.from, ...acc };
  }
  function address(v) {
    v = decodeWords(v || "").trim();
    const m = v.match(/^(.*?)<\s*([^<>\s]+@[^<>\s]+)\s*>/);
    const name = m ? m[1].trim().replace(/^"|"$/g, "").trim() : "";
    const addr = (m ? m[2] : (v.match(/[^\s<>"]+@[^\s<>"]+/) || [""])[0]).toLowerCase();
    return { name, address: addr, domain: addr.includes("@") ? addr.split("@").pop() : "" };
  }
  const registrable = d => { const p = S.splitDomain(S.toUnicode(d)); return p.suffix ? p.core + "." + p.suffix : p.core; };
  const isOfficial = (d, list) => list.some(p => d === p || d.endsWith("." + p));
  const F = (kind, pts, info) => ({ kind, pts, info });

  function analyzeEmail(raw, protectedList, allow = []) {
    const msg = parse(raw);
    const findings = [];
    const cand = {};
    const from = address((msg.H.from || [""])[0]);
    const replyTo = address((msg.H["reply-to"] || [""])[0]);
    const subject = decodeWords((msg.H.subject || [""])[0]);

    // Authentication results (SPF / DKIM / DMARC)
    const auth = {};
    for (const m of ((msg.H["authentication-results"] || [""])[0]).matchAll(/\b(spf|dkim|dmarc)=([a-z]+)/gi)) {
      const k = m[1].toLowerCase(); if (!auth[k]) auth[k] = m[2].toLowerCase();
    }
    const failed = Object.entries(auth).filter(([, v]) => v === "fail" || v === "softfail").map(([k, v]) => `${k}=${v}`);
    if (failed.length) findings.push(F("auth-fail", 30, { checks: failed }));

    // Sender domain
    let senderOfficial = false;
    const fromDom = from.domain ? S.toUnicode(from.domain) : "";
    if (fromDom) {
      const r = S.analyze(fromDom, protectedList, allow);
      senderOfficial = r.official;
      if (!r.official && r.score > 0) { findings.push(F("sender-lookalike", Math.min(60, r.score), { domain: r.unicode, target: r.target })); cand.sender = r.target; }
    }

    // Display name that claims a protected brand
    if (from.name && fromDom) {
      const norm = S.skeleton(from.name).replace(/[\s.,'"()\[\]|:!]/g, "");
      const words = from.name.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean).map(S.skeleton);
      for (const p of protectedList) {
        const core = S.skeleton(S.splitDomain(p).core);
        const len = [...core].length;
        const claims = len >= 5 ? (norm.includes(core) || ([...norm].length >= 6 && core.startsWith(norm))) : len >= 3 && words.includes(core);
        if (claims && !(fromDom === p || fromDom.endsWith("." + p))) {
          findings.push(F("display-spoof", 45, { name: from.name, brand: p, domain: fromDom }));
          if (FREEMAIL.has(fromDom)) findings.push(F("freemail", 15, { domain: fromDom }));
          cand.display = p;
          break;
        }
      }
    }

    // Reply-To going somewhere else
    if (replyTo.domain && fromDom && registrable(replyTo.domain) !== registrable(fromDom)) {
      findings.push(F("reply-to", FREEMAIL.has(replyTo.domain) ? 25 : 20, { reply: replyTo.address, from: from.address }));
    }

    // Links: HTML anchors (text vs real target) and URLs in plain text
    const links = [];
    const seen = new Set();
    const add = (href, shown) => {
      if (!/^https?:\/\//i.test(href) || seen.has(href)) return;
      seen.add(href);
      const r = S.analyze(href, protectedList, allow);
      links.push({ href, shown, host: r.unicode, score: r.official ? 0 : r.score, level: r.official ? "OFFICIAL" : r.level, target: r.target });
    };
    for (const h of msg.html) for (const m of h.matchAll(/<a\b[^>]*?href\s*=\s*(["'])(.*?)\1[^>]*>([\s\S]*?)<\/a>/gi)) add(entities(m[2]).trim(), stripHtml(m[3]));
    for (const t of msg.text) for (const m of t.matchAll(/(?:https?:\/\/|www\.)[^\s<>"')\]]+/gi)) add(m[0].replace(/[.,;:!?]+$/, "").replace(/^www\./i, "http://www."), "");

    const worst = links.filter(l => l.level !== "OFFICIAL").sort((a, b) => b.score - a.score)[0];
    if (worst && worst.score >= 30) { findings.push(F("bad-link", Math.min(60, worst.score), { host: worst.host, target: worst.target })); cand.link = worst.target; }
    for (const l of links) {
      const shownDom = (l.shown.trim().match(/^(?:https?:\/\/)?((?:[\p{L}\p{N}-]+\.)+[\p{L}]{2,})(?:[\/\s]|$)/u) || [])[1];
      if (shownDom && registrable(shownDom) !== registrable(l.host)) { findings.push(F("link-mismatch", 40, { shown: shownDom.toLowerCase(), real: l.host })); break; }
    }
    if (links.some(l => /^\d{1,3}(\.\d{1,3}){3}$/.test(l.host))) findings.push(F("ip-link", 30, {}));

    // Pressure words
    const fullText = (subject + " " + msg.text.join(" ") + " " + msg.html.map(stripHtml).join(" ")).toLowerCase();
    const words = PRESSURE.filter(w => fullText.includes(w));
    if (words.length) findings.push(F("pressure", Math.min(20, 5 * words.length), { words }));

    // Attachments
    let attPts = 0, risky = [];
    for (const name of msg.attachments) {
      const parts = name.toLowerCase().split(".");
      const ext = parts.length > 1 ? parts.pop() : "";
      const pts = (BAD_EXT[ext] || 0) + (parts.length > 1 && ["pdf","doc","docx","xls","xlsx","jpg","png"].includes(parts[parts.length - 1]) && BAD_EXT[ext] >= 35 ? 10 : 0);
      if (pts) { risky.push(name); attPts = Math.max(attPts, pts); }
    }
    if (risky.length) findings.push(F("attachment", attPts, { files: risky }));

    const target = cand.sender || cand.link || cand.display || null;
    const score = Math.min(100, findings.reduce((s, f) => s + f.pts, 0));
    const level = score >= 60 ? "HIGH" : score >= 30 ? "MEDIUM" : score > 0 ? "LOW" : "NONE";
    return { score, level, target, findings, from, replyTo, subject, auth, links, attachments: msg.attachments,
             hasHeaders: msg.hasHeaders, senderOfficial };
  }
  return { analyzeEmail, parse };
})();
if (typeof module !== "undefined") module.exports = ShabeehEmail;
