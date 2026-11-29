# Shabeeh · شبيه 🔍

English · **[العربية](README.ar.md)**

**[🌐 Live demo](https://ebra-133.github.io/shabeeh)** · **[🧩 Download the browser extension](https://ebra-133.github.io/shabeeh/shabeeh-extension.zip)**

**A lookalike-domain detector with first-class support for Arabic homoglyphs.**

Phishers register domains that *look* like your bank: `paypa1.com`, `аpple.com` with a Cyrillic `а`,
or a link with an invisible character in the middle. Most detection tools only understand Latin tricks.
Shabeeh also catches **Arabic and Persian lookalikes** in Arabic domains (IDN) such as `.السعودية`:
`ى` / `ي` / `ی`, `ك` / `ک`, `ة` / `ه`, tatweel stretching (`ـ`) and mixed Arabic and Persian digits (`٤` / `۴`).

It has six parts. The core check works offline; **online checks are on by default and can be switched off**:

| Part | What it does |
|---|---|
| **Detection engine** (Python) | Scores any domain 0–100 and explains why |
| **Live monitor** (Python) | Reads Certificate Transparency logs directly (RFC 6962) and flags new lookalike domains as soon as they get a TLS certificate |
| **Website** (JavaScript) | Paste an SMS or link; see the domain letter by letter with fake characters highlighted, plus the domain's age and blocklist status. Arabic and English |
| **Online checks** (all of the above) | Flags **known phishing sites** from public blocklists (matched on the device) and **brand-new domains** using their registration date (RDAP), so it also catches dangerous sites that imitate nobody |
| **Phishing email check** (Python + JavaScript) | Paste an email or upload a `.eml` file: lookalike sender, deceptive display name, Reply-To, SPF/DKIM/DMARC, lying links, pressure words, risky attachments |
| **Browser extension** (Chrome / Edge / Brave) | Red warning banner on lookalike sites, warnings when hovering suspicious links, phishing warnings inside Gmail, and a coloured toolbar badge |

## ✨ What it detects

| Technique | Example | Points |
|---|---|---|
| `homoglyph`: lookalike characters | `аpple.com` (Cyrillic а), `paypa1.com` | 60 |
| `homoglyph`, Arabic ⭐ | `الراجحى` (ى instead of ي) | 60 |
| `mixed-scripts`: alphabets mixed in one word | Latin + Cyrillic | 35 |
| `persian-variant` ⭐: Persian letters in an Arabic domain | `ی`, `ک` | 15 |
| `mixed-digits` ⭐: mixed digit systems | `٤` with `۴` | 25 |
| `tatweel` ⭐: kashida stretching | `الراجـحي` | 15 |
| `invisible-chars`: zero-width characters | `pay​pal.com` | 40 |
| `typosquat`: deliberate typo | `arammex.com`, `alrajhibnak.com.sa` | 30–45 |
| `tld-swap`: same name, other ending | `alrajhibank.com` | 35 |
| `combosquat`: brand plus extra words | `absher-update.net` | 25–35 |
| `subdomain-abuse`: brand only as a prefix | `alrajhibank.com.sa.verify-now.xyz` | 45 |
| `at-trick`: text before `@` is ignored | `https://paypal.com@evil.com` opens evil.com | 40–60 |
| `phishing-keywords`: bait words | login, verify, تحديث | +5 each (max 15) |

**Risk levels:** `HIGH` ≥ 60 · `MEDIUM` 30–59 · `LOW` 1–29.

## 🧠 How it works

1. **Decode:** punycode (`xn--`) labels are turned back into the characters a browser displays.
2. **Skeleton:** every lookalike character is folded into one canonical form (`ى`/`ی` → `ي`, `0` → `o`, `rn` → `m`). Two domains with the same skeleton look the same to a human.
3. **Structural checks:** mixed alphabets, invisible characters, tatweel, the `@` trick.
4. **Compare:** against each protected domain using Damerau-Levenshtein distance, brand embedding and subdomain checks.
5. **Score:** points add up to a 0–100 risk score, with one human-readable reason per point.

## 🚀 Quick start

The engine and the live monitor need only Python 3.9+ (standard library).

```bash
# Check domains
python -m shabeeh check xn--pple-43d.com alrajhibank-login.com

# Scan a file
python -m shabeeh scan sample_domains.txt --min-score 30

# See the skeleton of any text
python -m shabeeh skeleton "الراجحى"

# Generate lookalikes of your own domain (defensive) and check them
python tools/generate_variants.py paypal.com | python -m shabeeh scan -

# Run the tests
python -m unittest -v
```

## 📧 Phishing emails

```bash
python -m shabeeh email samples/emails/arabic_bank_phish.eml
python -m shabeeh email message.eml --json
```

| Check | Example | Points |
|---|---|---|
| `auth-fail`: SPF / DKIM / DMARC failed | `spf=fail dmarc=fail` | 30 |
| `sender-lookalike`: sender domain imitates a brand | `service@paypa1-billing.com` | up to 60 |
| `display-spoof`: display name claims a brand | `"مصرف الراجحي" <alerts@alrajhi-secure.com>` | 45 |
| `freemail`: brand writing from a free mailbox | `"Absher" <…@gmail.com>` | +15 |
| `reply-to`: replies go somewhere else | Reply-To a Gmail address | 20–25 |
| `link-mismatch`: link text shows one site, opens another | text `alrajhibank.com.sa` → `…verify-now.xyz` | 40 |
| `bad-link`: lookalike link domain | `absher-update.net` | up to 60 |
| `ip-link`: link to a bare IP address | `http://185.23.44.10/login` | 30 |
| `pressure`: urgency words (Arabic + English) | "عاجل", "خلال 24 ساعة", "verify your account" | 5 each (max 20) |
| `attachment`: risky attachment | `invoice.pdf.html`, `.exe`, `.iso` | 15–50 |

The parser handles MIME multipart, base64, quoted-printable and RFC 2047 encoded Arabic headers.
It is small on purpose and mirrors `web/email.js`, and a test checks that both give identical results.
Sample emails live in `samples/emails/`.

## 📡 Live monitoring

Every TLS certificate is published in public **Certificate Transparency** logs. A phishing site needs a
certificate to show the padlock, so Shabeeh watches the logs and catches lookalikes **before the scam SMS goes out**.
It talks to the logs directly (Google, Cloudflare, DigiCert…) following RFC 6962 and parses certificates itself,
with no third-party feed.

```bash
python -m shabeeh monitor --demo                    # offline simulation
python -m shabeeh monitor                           # live, HIGH alerts only
python -m shabeeh monitor --min-score 30 --logs 10  # MEDIUM and up, 10 logs
```

Alerts are appended to `alerts/alerts.jsonl` (one JSON object per line), one alert per registrable domain.

Alternative sources: `--source certstream` (needs `pip install websockets`) and
`python -m shabeeh hunt --keyword alrajhi --days 30`, which searches crt.sh. Both public services are often down,
which is why direct log reading is the default.

### Tuned on real traffic

A first live run over ~68,000 domains raised 107 alerts, many of them false positives
(`microsoft-int.com`, `moon.church` vs `noon`, `stc-plumblng.com`). Each one became a regression test, and the rules were tuned:
one alert per registrable domain, no typo matching on brands shorter than 5 letters, and brand-plus-neutral-word
domains downgraded to LOW unless they contain bait words.

## 🌐 Website

`web/engine.js` is a JavaScript port of the engine; a test checks it returns exactly the same results as the Python version.
`python web/build.py` inlines it into `docs/index.html`, a single file ready for **GitHub Pages**
(Settings → Pages → Branch `main`, folder `/docs`).

## 🌐 Online checks: domain age and known phishing sites

The offline engine catches *impersonation*. Online checks add two signals that catch dangerous sites that imitate nobody:

| Check | How | Points | Privacy |
|---|---|---|---|
| `blocklisted`: known phishing site | Lists of active phishing domains are **downloaded and matched on the device** | 80 | nothing about the user is sent |
| `new-domain`: registered days ago | **RDAP** (the standard successor of WHOIS) asks the domain's registry for its registration date | 30 (< 30 days), 15 (< 90 days) | only the domain name is sent |

Sources, merged on the device:

| Source | Refreshed | License |
|---|---|---|
| [phishunt.io](https://phishunt.io), mirrored **every hour** by `.github/workflows/update-feeds.yml` into `docs/feeds/phishing-domains.txt` | hourly | CC0 |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) active phishing domains | every 12 h | MIT |
| [OpenPhish community feed](https://github.com/openphish/public_feed) (extension and CLI) | every 12 h | non-commercial use |

Blocklists always lag behind attackers: a site is only listed after someone reports it. That is why Shabeeh's
lookalike detection, brand-new-domain check and live Certificate Transparency monitor matter: they work from the first minute.

- **Website:** "Online check" toggle (on by default, remembered).
- **Extension:** checks for fresh lists every hour (each source on its own schedule); domain age is cached for 7 days; both can be switched off in the popup.
- **Command line:** add `--online`, e.g. `python -m shabeeh check suspicious-site.top --online`.

Some country-code domains (such as `.sa`) may not publish RDAP; their age then shows as unknown.

## 🧩 Browser extension

The `extension/` folder is a Manifest V3 extension for Chrome, Edge and Brave, built on the same engine:

- **Warning banner** on any site that imitates a protected domain, with a button to the real site.
- **Hover warnings:** point at a suspicious link and see who it imitates before you click.
- **Gmail warnings:** open a phishing email in Gmail and a red warning appears above it, with the reasons. Gmail does not show raw headers, so this uses the sender, subject, body and links; for SPF/DKIM/DMARC checks paste the full email on the website.
- **Toolbar badge:** `!` dangerous, `?` suspicious, `✓` official; the popup shows the reasons and checks any link you paste.
- Arabic or English, following the browser language. Nothing leaves the device.

**[⬇ Download the extension](https://ebra-133.github.io/shabeeh/shabeeh-extension.zip)**, unzip it, open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and choose the unzipped folder (the one with `manifest.json`).

## ⚙️ Configuration

- `protected_domains.txt`: official domains to protect (the Arabic `الراجحي.السعودية` entry is a demo).
- `allowlist.txt`: genuine domains that resemble a brand and must never be flagged, such as `googleapis.com`.

## 📁 Layout

```
shabeeh/
├── shabeeh/
│   ├── confusables.py   # lookalike tables (Latin + Arabic)
│   ├── detector.py      # detection engine and scoring
│   ├── ctlog.py         # direct CT log reader (RFC 6962) + DER certificate parser
│   ├── sources.py       # certstream, crt.sh and demo sources
│   ├── monitor.py       # monitoring loop and alerts
│   ├── email_check.py   # phishing-email analyzer
│   ├── online.py        # RDAP domain age + phishing blocklists
│   └── cli.py           # command line
├── web/                 # website sources (engine.js, template.html, build.py)
├── docs/                # built website for GitHub Pages
├── extension/           # Chrome / Edge / Brave extension (Manifest V3)
├── samples/emails/      # phishing and genuine sample emails
├── tests/               # 55 tests, including Python/JavaScript parity
├── tools/
├── protected_domains.txt
├── allowlist.txt
└── sample_domains.txt
```

## 🗺️ Roadmap

- [x] Detection engine with Arabic homoglyph support
- [x] Live monitoring from Certificate Transparency logs
- [x] "Check a link" website (Arabic / English)
- [x] Browser extension
- [x] Phishing email analysis
- [x] Email warnings inside Gmail (extension)
- [ ] Outlook web support
- [x] Domain age (RDAP) and known-phishing blocklists
- [ ] DNS and page screenshot enrichment
- [ ] Telegram alerts and a monitoring dashboard
- [ ] A one-month report on lookalike domains targeting Gulf brands

## ⚠️ Disclaimer

Shabeeh is a **defensive** tool. Every flagged domain is an automated finding and needs human verification
before anyone is accused or a report is filed. No warning does not mean a link is safe.
