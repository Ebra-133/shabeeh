"""Inline engine.js into template.html -> docs/index.html (ready for GitHub Pages)."""
from pathlib import Path
here = Path(__file__).parent
page = (here / "template.html").read_text(encoding="utf-8")
engine = (here / "engine.js").read_text(encoding="utf-8")
out = here.parent / "docs" / "index.html"
out.parent.mkdir(exist_ok=True)
out.write_text(page.replace("/*ENGINE*/", engine), encoding="utf-8")
print(f"built {out}")
