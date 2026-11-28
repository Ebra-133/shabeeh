"""Inline engine.js into template.html -> docs/index.html (GitHub Pages) and copy it to extension/."""
from pathlib import Path
here = Path(__file__).parent
page = (here / "template.html").read_text(encoding="utf-8")
engine = (here / "engine.js").read_text(encoding="utf-8")
out = here.parent / "docs" / "index.html"
out.parent.mkdir(exist_ok=True)
import json
email = (here / "email.js").read_text(encoding="utf-8")
samples_dir = here.parent / "samples" / "emails"
samples = {key: (samples_dir / name).read_text(encoding="utf-8") for key, name in
           [("ar", "arabic_bank_phish.eml"), ("pp", "paypal_limited_phish.eml"), ("ok", "paypal_genuine.eml")]}
online = (here / "online.js").read_text(encoding="utf-8")
page = page.replace("/*ENGINE*/", engine).replace("/*EMAIL*/", email).replace("/*ONLINE*/", online)
page = page.replace("/*SAMPLES*/{}", json.dumps(samples, ensure_ascii=False).replace("</", "<\\/"))
out.write_text(page, encoding="utf-8")
print(f"built {out}")
# The browser extension uses the same engine.
(here.parent / "extension" / "engine.js").write_text(engine, encoding="utf-8")
(here.parent / "extension" / "email.js").write_text(email, encoding="utf-8")
(here.parent / "extension" / "online.js").write_text(online, encoding="utf-8")
print("copied engine.js to extension/")

# Downloadable extension for the website: docs/shabeeh-extension.zip
import zipfile
ext = here.parent / "extension"
with zipfile.ZipFile(here.parent / "docs" / "shabeeh-extension.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(ext.rglob("*")):
        if f.is_file() and "__pycache__" not in f.parts:
            z.write(f, f.relative_to(ext).as_posix())  # files at the root: no nested folder after unzipping
print("zipped extension to docs/shabeeh-extension.zip")
