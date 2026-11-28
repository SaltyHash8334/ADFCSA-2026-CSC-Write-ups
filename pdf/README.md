# Print editions

Each write-up in this repository also exists as a styled PDF — the same content, laid out as a
dark, terminal-flavoured document (the look of our favourite CTF write-up: stat cards, tinted
section headers, window-framed code blocks and a "kill shot" flag panel).

| File | What it is |
|---|---|
| `ADFCSA-2026-CSC-Write-Ups.pdf` | The whole submission, **369 pages**, in mission order |
| `<slug>.pdf` | One document per challenge, named after `writeups/<slug>.md` |

## How they are built

The Markdown in `writeups/` is the source of truth. The PDFs are generated from it, never hand-edited:

```
build.py     Markdown → HTML, mapping each section onto a component
             (Mission card, attack-chain terminal, kill-shot panel, lessons cards …)
style.css    the palette and typography (slate background, magenta accent, mono for evidence)
merge.py     concatenates the per-challenge PDFs into the single book, in README index order
```

Rendered with Chromium's print engine:

```bash
python3 build.py                       # writes html/<slug>.html
for f in html/*.html; do
  chromium --headless=new --no-sandbox --disable-gpu --hide-scrollbars \
    --no-pdf-header-footer --print-to-pdf="pdfout/$(basename "$f" .html).pdf" \
    --virtual-time-budget=5000 "file://$PWD/$f"
done
python3 merge.py                       # -> pdfout/ADFCSA-2026-CSC-Write-Ups.pdf
```

Page size is A4 (set with `@page` in the stylesheet); cards, tables and code windows are kept
whole across page breaks, and the background is printed (`print-color-adjust: exact`).

## Notes

* A PDF regenerated from a changed `writeups/<slug>.md` will differ in pagination — that is expected;
  the Markdown is canonical and the PDF is a rendering of it.
* The dark palette is intentional for screen reading. If you need to print on paper, add
  `filter: invert(1) hue-rotate(180deg)` to `body` in `style.css` before building, or print with a
  light theme override.
