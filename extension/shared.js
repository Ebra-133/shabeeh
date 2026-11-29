// Shared data and texts for the content script and the popup.
const SHB = (() => {
  const BASE = ["paypal.com","apple.com","google.com","microsoft.com","amazon.com","netflix.com","alrajhibank.com.sa","emiratesnbd.com","nbk.com","kfh.com","qnb.com","absher.sa","stc.com.sa","etisalat.ae","du.ae","aramex.com","noon.com","الراجحي.السعودية"];
  const ALLOW = ["googleapis.com","googleusercontent.com","gstatic.com","amazonaws.com","cloudfront.net","paypalobjects.com","microsoftonline.com","icloud.com"];
  const browserLang = (navigator.language || "en").startsWith("ar") ? "ar" : "en";

  const T = {
    ar: {
      dir: "rtl",
      levels: {HIGH: "خطير: لا تدخل بياناتك", MEDIUM: "مشبوه: انتبه", LOW: "علامة بسيطة", NONE: "ما لقينا علامات انتحال", OFFICIAL: "موقع رسمي معروف"},
      bannerTitle: "تحذير من شبيه", imitates: t => `هذا الموقع يشبه ${t} لكنه مو هو.`,
      goReal: t => `روح لـ ${t} الرسمي`, ignore: "تجاهل لهذا الموقع", close: "إغلاق",
      linkWarn: t => `⚠ هذا الرابط يقلد ${t}`, linkWarnNo: "⚠ رابط مشبوه",
      thisSite: "الموقع الحالي", check: "افحص رابط", checkBtn: "افحص", noSite: "افتح أي موقع عشان نفحصه.",
      protect: "المواقع المحمية", add: "أضف", why: "ليش؟", nomatch: "ما يشبه أي موقع محمي",
      footer: "قوائم التصيّد تنفحص على جهازك. وعشان نعرف عمر النطاق، ينرسل اسم النطاق بس للسجل الرسمي، وتقدر تطفيه.",
      mailTitle: "تحذير من شبيه", mailImitates: t => `هذا الإيميل يتظاهر إنه من ${t}.`,
      mailNote: "لا تضغط الروابط ولا ترسل بياناتك. تأكد من التطبيق الرسمي.",
      fullMail: "افحص إيميل كامل (مع الـ headers) في موقع شبيه ←",
  mfind: {
   "auth-fail": ["فشل التحقق من المرسل", i => `الإيميل فشل في ${i.checks.join("، ")}، يعني غالباً مو من الجهة اللي يدّعيها`],
   "sender-lookalike": ["نطاق المرسل مزيف", i => `${i.domain} يقلد ${i.target}`],
   "display-spoof": ["اسم المرسل مخادع", i => `الاسم «${i.name}» يدّعي إنه ${i.brand}، بس الإيميل من ${i.domain}`],
   "freemail": ["جهة رسمية من إيميل مجاني", i => `البنوك والجهات الرسمية ما ترسل من ${i.domain}`],
   "reply-to": ["الرد يروح لمكان ثاني", i => `لو رديت يروح ردك لـ ${i.reply} مو ${i.from}`],
   "bad-link": ["رابط مزيف", i => `${i.host}${i.target ? ` يقلد ${i.target}` : ""}`],
   "link-mismatch": ["رابط يكذب", i => `النص يقول ${i.shown} بس الرابط يفتح ${i.real}`],
   "ip-link": ["رابط لعنوان IP", () => "المواقع الرسمية ما تستخدم أرقام بدل الاسم"],
   "pressure": ["أسلوب ضغط واستعجال", i => i.words.join("، ")],
   "attachment": ["مرفق خطير", i => i.files.join("، ")]
  },
      oAge: "عمر النطاق", oList: "قوائم التصيّد", oUnknown: "غير معروف", oWait: "جاري الفحص…",
      oDays: (d, c) => d < 1 ? `انسجل اليوم (${c})` : d < 365 ? `${d} يوم (من ${c})` : `${Math.floor(d / 365)} سنة (من ${c})`,
      oListed: "⚠ موقع تصيّد معروف", oClean: "غير موجود", oOff: "مطفي",
      setAge: "اعرف عمر النطاق (يرسل اسم النطاق للسجل الرسمي)", setLists: "قوائم مواقع التصيّد (تنزل لجهازك)",
      settings: "الفحص من الإنترنت", listCount: n => `${n.toLocaleString("ar")} موقع تصيّد في القائمة`,
      updated: m => m < 1 ? "تحدّثت الحين" : m < 60 ? `تحدّثت قبل ${m} دقيقة` : `تحدّثت قبل ${Math.round(m / 60)} ساعة`,
      find: {
        "blocklisted": ["موقع تصيّد معروف", () => "موجود في قائمة مواقع التصيّد النشطة"],
        "new-domain": ["نطاق جديد", i => `انسجل قبل ${i.days} يوم بس`],
        "homoglyph": ["حروف شبيهة", i => `«${i.fake}» شكله مطابق لـ «${i.real}»`],
        "typosquat": ["خطأ كتابي مقصود", i => `«${i.fake}» يختلف عن «${i.real}» ${i.n === 1 ? "بحرف واحد" : "بحرفين"}`],
        "tld-swap": ["امتداد مختلف", i => `نفس اسم ${i.real} بس ينتهي بـ .${i.suffix}`],
        "combosquat": ["اسم العلامة مع كلمات زيادة", i => `يحط «${i.real}» داخل «${i.fake}»`],
        "subdomain": ["الاسم في بداية الرابط فقط", i => `الموقع الحقيقي هو ${i.host}`],
        "at-trick": ["خدعة @", i => `الرابط يفتح فعلياً ${i.host}`],
        "punycode": ["ترميز يخفي الشكل", i => `شكله الحقيقي ${i.real}`],
        "invisible": ["حروف مخفية", i => `${i.codes.length} حرف ما ينشاف`],
        "mixed-scripts": ["خلط أبجديات", i => `«${i.label}» فيه أكثر من أبجدية`],
        "mixed-digits": ["خلط أرقام", i => `«${i.label}» يخلط أرقام عربية وفارسية`],
        "tatweel": ["تطويل", i => `«${i.label}» فيه تطويل (ـ)`],
        "persian": ["حروف فارسية", i => `${i.chars.join(" ")} بدل الحرف العربي`],
        "keywords": ["كلمات طُعم", i => i.words.join("، ")]
      }
    },
    en: {
      dir: "ltr",
      levels: {HIGH: "Dangerous: don't enter your details", MEDIUM: "Suspicious: be careful", LOW: "Minor warning sign", NONE: "No impersonation signs found", OFFICIAL: "Known official site"},
      bannerTitle: "Shabeeh warning", imitates: t => `This site looks like ${t}, but it isn't.`,
      goReal: t => `Go to the real ${t}`, ignore: "Ignore for this site", close: "Close",
      linkWarn: t => `⚠ This link imitates ${t}`, linkWarnNo: "⚠ Suspicious link",
      thisSite: "Current site", check: "Check a link", checkBtn: "Check", noSite: "Open a website to check it.",
      protect: "Protected sites", add: "Add", why: "Why?", nomatch: "Doesn't resemble any protected site",
      footer: "Phishing lists are checked on your device. Only the domain name is sent to the registry to look up its age, and you can turn that off.",
      mailTitle: "Shabeeh warning", mailImitates: t => `This email pretends to come from ${t}.`,
      mailNote: "Don't click its links or send your details. Check in the official app.",
      fullMail: "Check a full email (with headers) on the Shabeeh website →",
  mfind: {
   "auth-fail": ["Sender authentication failed", i => `Failed ${i.checks.join(", ")}: it probably isn't from who it claims`],
   "sender-lookalike": ["Lookalike sender domain", i => `${i.domain} imitates ${i.target}`],
   "display-spoof": ["Deceptive sender name", i => `The name “${i.name}” claims to be ${i.brand}, but the mail comes from ${i.domain}`],
   "freemail": ["Official brand on a free mailbox", i => `Banks and agencies don't write from ${i.domain}`],
   "reply-to": ["Replies go elsewhere", i => `Your reply would go to ${i.reply}, not ${i.from}`],
   "bad-link": ["Fake link", i => `${i.host}${i.target ? ` imitates ${i.target}` : ""}`],
   "link-mismatch": ["Lying link", i => `The text says ${i.shown} but the link opens ${i.real}`],
   "ip-link": ["Link to an IP address", () => "Official sites don't use numbers instead of a name"],
   "pressure": ["Pressure and urgency", i => i.words.join(", ")],
   "attachment": ["Dangerous attachment", i => i.files.join(", ")]
  },
      oAge: "Domain age", oList: "Phishing lists", oUnknown: "unknown", oWait: "Checking…",
      oDays: (d, c) => d < 1 ? `registered today (${c})` : d < 365 ? `${d} days (since ${c})` : `${Math.floor(d / 365)} years (since ${c})`,
      oListed: "⚠ known phishing site", oClean: "not listed", oOff: "off",
      setAge: "Look up domain age (sends the domain name to the registry)", setLists: "Phishing site lists (downloaded to this device)",
      settings: "Online checks", listCount: n => `${n.toLocaleString("en")} phishing sites in the list`,
      updated: m => m < 1 ? "updated just now" : m < 60 ? `updated ${m} min ago` : `updated ${Math.round(m / 60)} h ago`,
      find: {
        "blocklisted": ["Known phishing site", () => "On a list of active phishing sites"],
        "new-domain": ["Brand-new domain", i => `Registered only ${i.days} days ago`],
        "homoglyph": ["Look-alike letters", i => `“${i.fake}” looks identical to “${i.real}”`],
        "typosquat": ["Deliberate typo", i => `“${i.fake}” is ${i.n === 1 ? "one character" : "two characters"} away from “${i.real}”`],
        "tld-swap": ["Different ending", i => `Same name as ${i.real}, ends in .${i.suffix}`],
        "combosquat": ["Brand plus extra words", i => `Puts “${i.real}” inside “${i.fake}”`],
        "subdomain": ["Brand only as a prefix", i => `The real site is ${i.host}`],
        "at-trick": ["The @ trick", i => `The link really opens ${i.host}`],
        "punycode": ["Encoding hides the shape", i => `It really reads ${i.real}`],
        "invisible": ["Invisible characters", i => `${i.codes.length} hidden character(s)`],
        "mixed-scripts": ["Mixed alphabets", i => `“${i.label}” mixes alphabets`],
        "mixed-digits": ["Mixed digits", i => `“${i.label}” mixes Arabic and Persian digits`],
        "tatweel": ["Tatweel stretching", i => `“${i.label}” contains a tatweel (ـ)`],
        "persian": ["Persian letters", i => `${i.chars.join(" ")} instead of the Arabic letter`],
        "keywords": ["Bait words", i => i.words.join(", ")]
      }
    }
  };

  const esc = s => String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  // lang: the user's choice from the popup, or the browser language.
  const load = () => new Promise(res => chrome.storage.local.get({mine: [], ignored: [], lang: browserLang}, res));
  const protectedList = mine => [...BASE, ...mine].map(Shabeeh.toUnicode);
  const levelOf = r => r.official ? "OFFICIAL" : r.level;
  const ask = msg => new Promise(res => { try { chrome.runtime.sendMessage(msg, v => { void chrome.runtime.lastError; res(v || null); }); } catch (e) { res(null); } });
  return { BASE, ALLOW, T, esc, load, protectedList, levelOf, ask };
})();
