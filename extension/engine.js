// Shabeeh detection engine - JavaScript port of shabeeh/detector.py (v0.4)
// Runs entirely in the browser: nothing is sent anywhere.
const Shabeeh = (() => {
  const LATIN = {"а":"a","в":"b","е":"e","ё":"e","һ":"h","і":"i","ї":"i","ј":"j","к":"k","м":"m","н":"h","о":"o","р":"p","с":"c","т":"t","у":"y","х":"x","ѕ":"s","ԁ":"d","ԛ":"q","ԝ":"w","ɡ":"g","ӏ":"l","ь":"b",
    "α":"a","β":"b","ε":"e","η":"n","ι":"i","κ":"k","ν":"v","ο":"o","ρ":"p","τ":"t","υ":"u","χ":"x","ω":"w","γ":"y",
    "ı":"i","ɩ":"i","ł":"l","ʟ":"l","ɑ":"a","ǝ":"e","ɛ":"e","ɵ":"o","ø":"o","ß":"b"};
  const ASCII = {"0":"o","1":"l","i":"l","|":"l","3":"e","5":"s","@":"a","$":"s"};
  const MULTI = [["rn","m"],["vv","w"],["cl","d"]];
  const AR = {"ک":"ك","ڪ":"ك","ی":"ي","ى":"ي","ې":"ي","ۍ":"ي","ئ":"ي",
    "ة":"ه","ھ":"ه","ہ":"ه","ە":"ه","أ":"ا","إ":"ا","آ":"ا","ٱ":"ا","ؤ":"و"};
  const CHAR = {...LATIN, ...AR};
  for (let i = 0; i < 10; i++) { CHAR[String.fromCharCode(0x660 + i)] = String(i); CHAR[String.fromCharCode(0x6F0 + i)] = String(i); }
  const PERSIAN = new Set(["ک","ڪ","ی","ھ","ہ","ې","ۍ","ە"]);
  const INVISIBLE = new Set(["​","‌","‍","⁠","﻿","­","‎","‏","؜"]);
  const TATWEEL = "ـ";
  const isDiacritic = c => { const p = c.codePointAt(0); return (p >= 0x64B && p <= 0x65F) || p === 0x670; };
  const SUFFIXES = new Set(["com.sa","gov.sa","net.sa","org.sa","edu.sa","med.sa","sch.sa","co.ae","gov.ae","ac.ae","net.ae","org.ae","com.kw","gov.kw","edu.kw","com.qa","gov.qa","edu.qa","com.bh","gov.bh","com.om","gov.om","co.om","com.eg","gov.eg","com.jo","gov.jo","co.uk","org.uk","gov.uk","com.au","com.my","gov.my"]);
  const KEYWORDS = ["login","signin","secure","security","update","verify","verification","account","support","help","service","billing","payment","pay","confirm","auth","wallet","refund","reward","gift","bonus","online","portal","app","customer","alert","unlock","track","delivery","تحديث","دخول","تسجيل","حساب","تفعيل","تحقق","دفع","خدمة","بنك"];
  const SCRIPTS = [["LATIN",/\p{Script=Latin}/u],["CYRILLIC",/\p{Script=Cyrillic}/u],["GREEK",/\p{Script=Greek}/u],["ARABIC",/\p{Script=Arabic}/u],["HEBREW",/\p{Script=Hebrew}/u],["ARMENIAN",/\p{Script=Armenian}/u],["CJK",/\p{Script=Han}/u],["OTHER",/./u]];
  const script = c => !/\p{L}/u.test(c) ? null : c === TATWEEL ? "ARABIC" : /\p{Script=Common}|\p{Script=Inherited}/u.test(c) ? null : SCRIPTS.find(([, r]) => r.test(c))[0];
  const digitSystem = c => { const p = c.codePointAt(0); if (c >= "0" && c <= "9") return "ASCII"; if (p >= 0x660 && p <= 0x669) return "ARABIC-INDIC"; if (p >= 0x6F0 && p <= 0x6F9) return "PERSIAN"; return null; };

  // RFC 3492 punycode decoder
  function punyDecode(input) {
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    const out = []; let n = 128, i = 0, bias = 72;
    let b = input.lastIndexOf("-"); if (b < 0) b = 0;
    for (let j = 0; j < b; j++) out.push(input.charCodeAt(j));
    const adapt = (delta, num, first) => { let k = 0; delta = first ? Math.floor(delta / damp) : delta >> 1; delta += Math.floor(delta / num);
      for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin)); return k + Math.floor((base - tMin + 1) * delta / (delta + skew)); };
    for (let idx = b > 0 ? b + 1 : 0; idx < input.length;) {
      const oldi = i; let w = 1;
      for (let k = base; ; k += base) {
        if (idx >= input.length) throw new Error("bad punycode");
        const c = input.charCodeAt(idx++);
        const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
        if (digit >= base) throw new Error("bad punycode");
        i += digit * w; const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break; w *= base - t;
      }
      bias = adapt(i - oldi, out.length + 1, oldi === 0); n += Math.floor(i / (out.length + 1)); i %= out.length + 1;
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }

  // "https://paypal.com@evil.com" opens evil.com: the part before @ is ignored.
  function userinfo(d) {
    const auth = d.trim().replace(/^[a-z]+:\/\//i, "").split(/[\/?#]/)[0];
    return auth.includes("@") ? auth.slice(0, auth.lastIndexOf("@")) : null;
  }
  function toUnicode(d) {
    d = d.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").split(/[\/?#]/)[0];
    d = d.slice(d.lastIndexOf("@") + 1).replace(/:\d+$/, "").replace(/^\.+|\.+$/g, "");
    return d.split(".").map(l => { if (l.startsWith("xn--")) { try { return punyDecode(l.slice(4)); } catch (e) { return l; } } return l; }).join(".");
  }
  function splitDomain(d) {
    const L = d.split(".").filter(Boolean);
    if (L.length >= 3 && SUFFIXES.has(L.slice(-2).join("."))) return { sub: L.slice(0, -3), core: L[L.length - 3], suffix: L.slice(-2).join(".") };
    if (L.length >= 2) return { sub: L.slice(0, -2), core: L[L.length - 2], suffix: L[L.length - 1] };
    return { sub: [], core: L[0] || "", suffix: "" };
  }
  const reg = p => p.suffix ? p.core + "." + p.suffix : p.core;
  const stripInvisible = t => [...t].filter(c => !INVISIBLE.has(c) && c !== TATWEEL && !isDiacritic(c)).join("");
  function skeleton(t) {
    t = stripInvisible(t.normalize("NFKC").toLowerCase());
    t = [...t].map(c => CHAR[c] ?? c).map(c => ASCII[c] ?? c).join("");
    for (const [a, b] of MULTI) t = t.split(a).join(b);
    return t.replace(/[-_]/g, "");
  }
  function editDistance(a, b) {
    if (a === b) return 0; a = [...a]; b = [...b];
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
    for (let j = 0; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
    return d[a.length][b.length];
  }
  const F = (kind, pts, info) => ({ kind, pts, info });

  function structural(raw, dec) {
    const out = [];
    if (raw.toLowerCase().includes("xn--")) out.push(F("punycode", 10, { real: dec }));
    const hidden = [...dec].filter(c => INVISIBLE.has(c)).map(c => "U+" + c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0"));
    if (hidden.length) out.push(F("invisible", 40, { codes: hidden }));
    for (const label of dec.split(".")) {
      const chars = [...label];
      const scripts = new Set(chars.map(script).filter(Boolean));
      if (scripts.size > 1) out.push(F("mixed-scripts", 35, { label, scripts: [...scripts] }));
      const digits = new Set(chars.map(digitSystem).filter(Boolean));
      if (digits.size > 1) out.push(F("mixed-digits", 25, { label }));
      if (label.includes(TATWEEL)) out.push(F("tatweel", 15, { label }));
      const pers = [...new Set(chars.filter(c => PERSIAN.has(c)))];
      if (pers.length && scripts.has("ARABIC")) out.push(F("persian", 15, { label, chars: pers }));
    }
    return out;
  }
  function keywordBonus(text) {
    const tokens = new Set(text.split(/[-_.\d]+/));
    const hits = KEYWORDS.filter(k => tokens.has(k) || ([...k].length >= 5 && text.includes(k))).sort();
    return [Math.min(15, 5 * hits.length), hits];
  }
  function matchTarget(c, p) {
    const cs = skeleton(c.core), ps = skeleton(p.core); let best = null;
    const keep = f => { if (!best || f.pts > best.pts) best = f; };
    const plen = [...ps].length;
    if (cs && cs === ps) {
      if (c.core !== p.core) keep(F("homoglyph", 60, { fake: c.core, real: p.core }));
      else if (c.suffix !== p.suffix) keep(F("tld-swap", 35, { real: reg(p), suffix: c.suffix }));
    } else if (plen >= 5) {
      const dist = editDistance(cs, ps);
      if (dist === 1) keep(F("typosquat", 45, { fake: c.core, real: p.core, n: 1 }));
      else if (dist === 2 && plen >= 8) keep(F("typosquat", 30, { fake: c.core, real: p.core, n: 2 }));
    }
    const tokens = new Set(c.core.split(/[-_]/).filter(Boolean).map(skeleton));
    if (cs !== ps && plen >= 3 && (tokens.has(ps) || (plen >= 6 && cs.includes(ps)))) keep(F("combosquat", 35, { fake: c.core, real: p.core }));
    if (plen >= 3 && c.sub.map(skeleton).includes(ps) && cs !== ps) keep(F("subdomain", 45, { real: p.core, host: reg(c) }));
    return best;
  }
  const level = s => s >= 60 ? "HIGH" : s >= 30 ? "MEDIUM" : s > 0 ? "LOW" : "NONE";

  function analyze(domain, protectedList, allow = []) {
    const dec = toUnicode(domain);
    const r = { domain, unicode: dec, score: 0, level: "NONE", target: null, official: false, findings: [] };
    for (const p of [...protectedList, ...allow]) if (dec === p || dec.endsWith("." + p)) { r.official = true; r.target = p; return r; }
    const findings = structural(domain, dec);
    const fake = userinfo(domain);
    let atBrand = null;
    if (fake) {
      const fu = toUnicode(fake);
      atBrand = protectedList.find(p => fu === p || fu.endsWith("." + p)) || null;
      findings.push(F("at-trick", atBrand ? 60 : 40, { fake, host: dec }));
    }
    const cand = splitDomain(dec); let best = null;
    for (const p of protectedList) { const f = matchTarget(cand, splitDomain(p)); if (f && (!best || f.pts > best.pts)) { best = f; r.target = p; } }
    if (best) {
      const [bonus, words] = keywordBonus(dec);
      if (best.kind === "combosquat" && !words.length) {
        if ([...splitDomain(r.target).core].length <= 3) { best = null; r.target = null; } else best.pts = 25;
      }
      if (best) { findings.push(best); if (bonus) findings.push(F("keywords", bonus, { words })); }
    }
    if (atBrand && !best) r.target = atBrand;
    if (!best && !atBrand) findings.forEach(f => f.pts = Math.floor(f.pts / 2));
    r.findings = findings;
    r.score = Math.min(100, findings.reduce((s, f) => s + f.pts, 0));
    r.level = level(r.score);
    return r;
  }

  // Pull every domain-looking token out of pasted text (an SMS, an email...)
  function extract(text) {
    const re = /(?:[a-z]+:\/\/)?(?:[^\s\/@]+@)?((?:[\p{L}\p{N}\p{M}​-‏⁠﻿­-]+\.)+[\p{L}\p{N}\p{M}-]{2,})/giu;
    const found = [];
    for (const m of text.matchAll(re)) { const d = m[0].replace(/[.\-]+$/, ""); if (!found.includes(d)) found.push(d); }
    return found;
  }
  // Is a host (or one of its parent domains) on a phishing blocklist?
  function isListed(host, list) {
    if (!list || !list.size) return false;
    const labels = toUnicode(host).replace(/^www\./, "").split(".");
    for (let i = 0; i < labels.length - 1; i++) if (list.has(labels.slice(i).join("."))) return true;
    return false;
  }
  // Add online evidence (blocklist hit, domain age) to an offline result.
  function enrich(r, info) {
    if (r.official || !info) return r;
    const out = { ...r, findings: r.findings.map(f => ({ ...f, info: { ...f.info } })), online: info };
    if (info.listed) out.findings.push(F("blocklisted", 80, {}));
    if (info.ageDays != null && info.ageDays >= 0) {
      if (info.ageDays < 30) out.findings.push(F("new-domain", 30, { days: info.ageDays }));
      else if (info.ageDays < 90) out.findings.push(F("new-domain", 15, { days: info.ageDays }));
    }
    out.score = Math.min(100, out.findings.reduce((a, f) => a + f.pts, 0));
    out.level = level(out.score);
    return out;
  }
  return { analyze, extract, enrich, isListed, toUnicode, skeleton, splitDomain, script, CHAR, ASCII, PERSIAN, INVISIBLE, TATWEEL };
})();
if (typeof module !== "undefined") module.exports = Shabeeh;
