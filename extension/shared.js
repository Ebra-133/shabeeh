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
      footer: "الفحص يصير على جهازك، وما نرسل أي شي.",
      find: {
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
      footer: "Everything runs on your device. Nothing is sent anywhere.",
      find: {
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
  return { BASE, ALLOW, T, esc, load, protectedList, levelOf };
})();
