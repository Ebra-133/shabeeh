<div dir="rtl">

# شبيه · Shabeeh 🔍

**[English](README.md)** · العربية

**[🌐 جرّب الموقع](https://ebra-133.github.io/shabeeh)** · **[🧩 حمّل إضافة المتصفح](https://ebra-133.github.io/shabeeh/shabeeh-extension.zip)**

أداة تكشف **النطاقات المزيفة** اللي تقلد البنوك والجهات الحكومية والشركات المشهورة، مع دعم خاص للحروف **العربية** المتشابهة.

## 🇸🇦 الفكرة

أغلب الأدوات العالمية تركز على الحيل الإنجليزية بس، و"شبيه" يغطي كمان الحيل **العربية** والفارسية.

## ✨ إيش تكشف؟

| النوع | مثال | النقاط |
|---|---|---|
| `homoglyph`: حروف شكلها نفس الحروف الأصلية | `аpple.com` (حرف a كيريلي)، `paypa1.com` | 60 |
| `homoglyph` عربي ⭐ | `الراجحى` (ى بدل ي) | 60 |
| `mixed-scripts`: خلط أبجديات في نفس الكلمة | لاتيني + كيريلي | 35 |
| `persian-variant` ⭐: حروف فارسية في نطاق عربي | `ی` و `ک` | 15 |
| `mixed-digits` ⭐: خلط أنظمة أرقام | `٤` مع `۴` | 25 |
| `tatweel` ⭐: مط الحروف | `الراجـحي` | 15 |
| `invisible-chars`: حروف مخفية | `pay​pal.com` | 40 |
| `typosquat`: خطأ كتابي | `arammex.com`، `alrajhibnak.com.sa` | 30–45 |
| `tld-swap`: نفس الاسم بامتداد ثاني | `alrajhibank.com` | 35 |
| `combosquat`: الاسم مع كلمة إضافية | `absher-update.net` | 35 |
| `subdomain-abuse`: الاسم في النطاق الفرعي | `alrajhibank.com.sa.verify-now.xyz` | 45 |
| `at-trick`: خدعة @ | `https://paypal.com@evil.com` يفتح evil.com | 40–60 |
| `phishing-keywords`: كلمات طُعم | login, verify, تحديث | +5 لكل كلمة (الحد 15) |

**مستوى الخطر:** `HIGH` من 60 وفوق، `MEDIUM` من 30 إلى 59، `LOW` من 1 إلى 29.

## 🧠 كيف تشتغل؟

1. **فك الترميز:** تحول نطاقات `xn--` (Punycode) لشكلها الحقيقي.
2. **الهيكل (Skeleton):** تحوّل كل حرف مشابه لحرف "معياري" واحد، يعني `ى`/`ی` تصير `ي`، و`0` تصير `o`، و`rn` تصير `m`. إذا طلع نطاقين بنفس الهيكل، فشكلهم واحد عند الإنسان.
3. **فحوص هيكلية:** خلط الأبجديات، والحروف المخفية، والتطويل.
4. **المقارنة:** تقارن النطاق بكل نطاق في قائمة الحماية (مسافة Damerau-Levenshtein، والدمج، والنطاقات الفرعية).
5. **النقاط:** تجمع النقاط وتطلع درجة الخطر من 100.

## 🚀 التشغيل

المرحلة 1 ما تحتاج أي مكتبات، يكفي Python 3.9 أو أحدث. المراقبة الحية كمان بدون مكتبات. مكتبة `websockets` تحتاجها بس لمصدر certstream، و `cryptography` بس لاختبارات الشهادات.

```bash
# فحص نطاقات مباشرة
python -m shabeeh check xn--pple-43d.com alrajhibank-login.com

# فحص ملف كامل
python -m shabeeh scan sample_domains.txt

# فقط الخطير، وإخراج JSON
python -m shabeeh scan sample_domains.txt --min-score 60 --json > report.json

# شوف "الهيكل" لأي نص
python -m shabeeh skeleton "الراجحى"

# توليد نسخ مزيفة محتملة من نطاقك (دفاعي: عشان تعرف وش ممكن ينسجل)
python tools/generate_variants.py paypal.com | python -m shabeeh scan -

# تشغيل الاختبارات
python -m unittest -v
```

### توسيع التغطية (اختياري)
```bash
python tools/fetch_confusables.py   # يحمّل قائمة Unicode الرسمية (آلاف الحروف المتشابهة)
```

## 📡 المرحلة 2: المراقبة الحية

كل موقع يطلع شهادة HTTPS ينسجل في سجلات عامة اسمها **Certificate Transparency Logs**.
المحتالين لازم يطلعون شهادة لموقعهم المزيف عشان يطلع فيه القفل 🔒، فـ"شبيه"
يقرأ هالسجلات لحظة بلحظة ويصيدهم **قبل ما ترسل رسالة النصب**.

"شبيه" يقرأ السجلات **مباشرة من مصدرها** (Google و Cloudflare و DigiCert وغيرهم)
حسب المعيار الرسمي **RFC 6962**، بدون أي سيرفر وسيط، ويحلل الشهادات بنفسه (DER parsing).

```bash
# تجربة بدون إنترنت (محاكاة)
python -m shabeeh monitor --demo

# مراقبة حية مباشرة من سجلات CT
python -m shabeeh monitor

# تنبيه على المتوسط والخطير، ومتابعة 10 سجلات
python -m shabeeh monitor --min-score 30 --logs 10
```
للإيقاف اضغط `Ctrl + C`. التنبيهات تنحفظ في `alerts/alerts.jsonl`، كل سطر تنبيه.

### مصادر بديلة
```bash
# بث certstream عبر WebSocket (يحتاج: pip install websockets)
python -m shabeeh monitor --source certstream
python -m shabeeh monitor --url ws://localhost:8080/domains-only   # سيرفرك الخاص

# وضع الصيد: يدوّر في crt.sh على شهادات آخر أيام فيها اسم العلامة
python -m shabeeh hunt --keyword alrajhi --days 30
```
> السيرفر العام لـ certstream وموقع crt.sh مجانيين بس كثير يطيحون أو يرجعون خطأ 502، عشان كذا المصدر الأساسي هو القراءة المباشرة من السجلات.

## 🌐 موقع "افحص رابط"

نسخة من محرك الكشف بـ JavaScript تشتغل في المتصفح، بدون سيرفر. تلصق رسالة SMS أو رابط،
ويطلع لك الرابط **حرف حرف**، والحروف المزيفة ملونة بالأحمر مع سبب كل تحذير.
الفحص كله يصير على جهاز المستخدم، وما ينرسل أي شي.

- `web/engine.js`: محرك الكشف (نفس نتائج نسخة Python بالضبط، والاختبار يتأكد من هذا)
- `web/template.html`: الواجهة
- `python web/build.py`: يدمجهم في ملف واحد `docs/index.html`

**النشر على GitHub Pages:** من صفحة المشروع ادخل Settings ← Pages، وفي Branch اختر `main` والمجلد `/docs`، واضغط Save.
بعد دقيقة يصير الموقع على `https://اسمك.github.io/shabeeh`.

## 📧 فحص إيميلات التصيّد

في الموقع، اختار تبويب **إيميل** والصق الإيميل كامل أو ارفع ملف `.eml`. ومن الطرفية:
```bash
python -m shabeeh email samples/emails/arabic_bank_phish.eml
```

يكشف: نطاق المرسل المزيف، والاسم المعروض اللي يدّعي إنه بنك، والجهات الرسمية اللي ترسل من Gmail،
والرد اللي يروح لإيميل ثاني، وفشل فحوصات SPF و DKIM و DMARC، والروابط اللي نصها يقول موقع وتفتح موقع ثاني،
وكلمات الاستعجال بالعربي والإنجليزي، والمرفقات الخطيرة مثل `invoice.pdf.html`.

## 🧩 إضافة المتصفح

مجلد `extension/` فيه إضافة لـ Chrome و Edge و Brave، وتستخدم نفس محرك الكشف:

- **شريط تحذير أحمر** فوق أي موقع يقلد موقع محمي، وفيه زر يوديك للموقع الرسمي.
- **تحذير قبل الضغط:** تمرّر الماوس على رابط مشبوه، ويطلع لك مين يقلد.
- **أيقونة ملونة في شريط المتصفح:** `!` خطير، و `?` مشبوه، و `✓` رسمي. وتضغطها عشان تشوف الأسباب وتفحص أي رابط.
- عربي أو إنجليزي حسب لغة المتصفح، وما ينرسل أي شي من جهازك.

**[⬇ حمّل الإضافة](https://ebra-133.github.io/shabeeh/shabeeh-extension.zip)**، وفك ضغطها، وافتح `chrome://extensions`، وفعّل **Developer mode**، واضغط **Load unpacked**، واختر مجلد `shabeeh-extension`.

## ⚙️ الإعدادات
- `protected_domains.txt`: النطاقات الرسمية اللي تبي تحميها. عدّلها على كيفك.
- `allowlist.txt`: نطاقات حقيقية تشبه العلامة التجارية ولازم ما تنكشف، مثل `googleapis.com`.

## 📁 الهيكل
```
shabeeh/
├── shabeeh/
│   ├── confusables.py   # جداول الحروف المتشابهة (لاتيني + عربي)
│   ├── detector.py      # محرك الكشف والنقاط
│   ├── ctlog.py         # قارئ سجلات CT مباشر (RFC 6962) + محلل شهادات
│   ├── sources.py       # مصادر بديلة: certstream و crt.sh والمحاكاة
│   ├── monitor.py       # حلقة المراقبة والتنبيهات
│   └── cli.py           # واجهة سطر الأوامر
├── web/                 # موقع "افحص رابط" (JavaScript)
├── docs/                # الموقع جاهز للنشر على GitHub Pages
├── extension/           # إضافة المتصفح
├── samples/emails/      # إيميلات تصيّد وإيميل حقيقي للتجربة
├── tests/               # 50 اختبار (منها تطابق Python مع JavaScript)
├── tools/
│   ├── fetch_confusables.py
│   └── generate_variants.py
├── protected_domains.txt
├── allowlist.txt
└── sample_domains.txt
```

## 🗺️ الخطة القادمة
- [x] **المرحلة 1:** محرك الكشف
- [x] **المرحلة 2:** مراقبة حية من Certificate Transparency Logs
- [ ] **المرحلة 3:** الإثراء: عمر النطاق (WHOIS)، وDNS، وصورة للصفحة
- [x] **موقع "افحص رابط"** للجوال والكمبيوتر
- [x] **إضافة المتصفح**
- [x] **فحص إيميلات التصيّد**
- [ ] **المرحلة 4:** تنبيهات تليجرام ولوحة Streamlit
- [ ] **المرحلة 5:** تقرير شهر كامل عن النطاقات المزيفة في الخليج

## ⚠️ ملاحظة
الأداة **دفاعية**، هدفها رصد الانتحال وحماية المستخدمين. أي نطاق تنبّه عليه تحليل تلقائي ويحتاج تحقق بشري قبل ما تتهم فيه أي جهة أو تبلّغ عنه.

</div>
