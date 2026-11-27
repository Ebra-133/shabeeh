"""Inline engine.js into template.html -> docs/index.html (GitHub Pages) and copy it to extension/."""
from pathlib import Path
here = Path(__file__).parent
page = (here / "template.html").read_text(encoding="utf-8")
engine = (here / "engine.js").read_text(encoding="utf-8")
out = here.parent / "docs" / "index.html"
out.parent.mkdir(exist_ok=True)
out.write_text(page.replace("/*ENGINE*/", engine), encoding="utf-8")
print(f"built {out}")
# The browser extension uses the same engine.
(here.parent / "extension" / "engine.js").write_text(engine, encoding="utf-8")
print("copied engine.js to extension/")

# Downloadable extension for the website: docs/shabeeh-extension.zip
import zipfile
ext = here.parent / "extension"
with zipfile.ZipFile(here.parent / "docs" / "shabeeh-extension.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(ext.rglob("*")):
        if f.is_file() and "__pycache__" not in f.parts:
            z.write(f, "shabeeh-extension/" + f.relative_to(ext).as_posix())
print("zipped extension to docs/shabeeh-extension.zip")
