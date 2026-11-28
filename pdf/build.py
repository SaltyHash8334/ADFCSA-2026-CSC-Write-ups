#!/usr/bin/env python3
"""Render the write-ups as dark, terminal-styled HTML (the 'As Per My Last Email' look),
ready to be printed to PDF by Chromium."""
import html, json, os, re, textwrap
import markdown

SRC = '/home/davey/csc-wu/build/out/writeups'
OUT = '/home/davey/csc-wu/build/pdf/html'
CSS = '/home/davey/csc-wu/build/pdf/style.css'
os.makedirs(OUT, exist_ok=True)

MD = markdown.Markdown(extensions=['tables', 'fenced_code', 'sane_lists', 'attr_list'])


def md(text):
    MD.reset()
    return MD.convert(text)


def esc(s):
    return html.escape(s, quote=False)


def plain(s):
    s = re.sub(r'`([^`]*)`', r'\1', s)
    s = re.sub(r'\*\*([^*]+)\*\*', r'\1', s)
    s = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', s)
    return s.strip()


ICONS = {
    'tldr': ('◎', 'blue'), 'brief': ('!', 'amber'), 'target': ('▤', ''), 'chain': ('⌗', ''),
    'recon': ('⌕', ''), 'investigation': ('⚗', ''), 'didnt': ('⚠', 'amber'),
    'breakthrough': ('⚡', 'amber'), 'exploitation': ('⚒', ''), 'flag': ('⚑', 'green'),
    'reasoning': ('◈', ''), 'traps': ('⚠', 'red'), 'defend': ('⛨', 'green'),
    'appendix': ('▤', ''), 'tags': ('#', ''),
}


def section_icon(title):
    t = title.lower()
    if 'tl;dr' in t: return 'tldr'
    if t.startswith('the brief'): return 'brief'
    if 'were looking at' in t or 'target' in t: return 'target'
    if 'chain' in t or 'mission map' in t: return 'chain'
    if 'recon' in t: return 'recon'
    if 'investigation' in t: return 'investigation'
    if 'didn' in t: return 'didnt'
    if 'breakthrough' in t: return 'breakthrough'
    if 'exploit' in t: return 'exploitation'
    if 'capturing the flag' in t: return 'flag'
    if 'reasoning' in t: return 'reasoning'
    if 'traps' in t: return 'traps'
    if 'defending' in t: return 'defend'
    if 'appendix' in t: return 'appendix'
    if 'tags' in t: return 'tags'
    return None


def fence_html(code, lang, caption, kind='term'):
    if kind == 'term':
        bar = '<div class="bar"><span class="p">&gt;_</span><span>kali@hacker-box:~</span></div>'
        return f'<pre class="term">{bar}<code>{esc(code)}</code></pre>'
    dots = '<span class="dots"><i></i><i></i><i></i></span>'
    return (f'<pre class="file"><div class="bar">{dots}<span>{esc(caption or "output")}</span></div>'
            f'<code>{esc(code)}</code></pre>')


def blocks_to_html(text, caption_prefix='output'):
    """markdown → html, then upgrade code fences into terminal/file windows."""
    out = md(text)
    # fenced code -> styled windows (markdown emits <pre><code class="language-x">)
    def repl(m):
        body = html.unescape(m.group(2))
        lang = (m.group(1) or '').replace('language-', '')
        shelly = bool(re.search(r'(^|\n)\s*(\$|#|>_|PORT|Nmap|HTTP/|GET |POST )', body))
        kind = 'term' if (shelly or lang in ('bash', 'sh', 'console', 'text', 'sql')) else 'file'
        cap = f'{caption_prefix}.{lang}' if lang else caption_prefix
        return fence_html(body, lang, cap, kind)
    out = re.sub(r'<pre><code class="(language-[^"]*)">(.*?)</code></pre>', repl, out, flags=re.S)
    out = re.sub(r'<pre><code>(.*?)</code></pre>', lambda m: fence_html(html.unescape(m.group(1)), '', caption_prefix, 'file'), out, flags=re.S)
    return out


def steps_html(text):
    """### Heading followed by content -> numbered step blocks."""
    parts = re.split(r'^### (.+)$', text, flags=re.M)
    out = []
    if parts[0].strip():
        out.append(blocks_to_html(parts[0], 'note'))
    for i in range(1, len(parts), 2):
        title = parts[i].strip()
        body = parts[i + 1] if i + 1 < len(parts) else ''
        out.append(f'<div class="step"><span class="n">{i//2 + 1}</span>'
                   f'<h3>{esc(plain(title))}</h3></div>')
        out.append(blocks_to_html(body, title.lower().replace(' ', '-')[:24] or 'step'))
    return '\n'.join(out)


def bullet_items(text):
    """Split a markdown list into items, keeping continuation lines."""
    items, cur = [], None
    for line in text.split('\n'):
        m = re.match(r'^\s*[-*]\s+(.*)$', line)
        if m:
            if cur is not None:
                items.append(cur.strip())
            cur = m.group(1)
        elif cur is not None and line.strip():
            cur += ' ' + line.strip()
    if cur is not None:
        items.append(cur.strip())
    return items


def chain_list(text):
    """Bullets -> coloured chain list."""
    items = bullet_items(text)
    if not items:
        return blocks_to_html(text)
    lis = []
    for it in items:
        m = re.match(r'\*\*(.+?)\*\*(.*)$', it.strip(), flags=re.S)
        if m:
            lead, rest = m.group(1), m.group(2).strip()
            low = lead.lower()
            cls = 'p'
            if any(k in low for k in ('recon', 'evidence', 'enumerat')): cls = 'b'
            elif any(k in low for k in ('exploit', 'own', 'rce', 'shell')): cls = 'r'
            elif any(k in low for k in ('reason', 'lesson', 'defen', 'general')): cls = 'g'
            elif 'why' in low: cls = 'a'
            body = blocks_to_html(rest).strip()
            body = re.sub(r'^<p>|</p>$', '', body)
            lis.append(f'<li><span class="kw {cls}">{esc(plain(lead))}</span> {body}</li>')
        else:
            lis.append(f'<li>{blocks_to_html(it.strip()).strip().removeprefix("<p>").removesuffix("</p>")}</li>')
    return f'<ol class="chain">{"".join(lis)}</ol>'


def cards3(text):
    items = bullet_items(text)
    cards = []
    for it in items[:3]:
        m = re.match(r'\*\*(.+?)\*\*(.*)$', it.strip(), flags=re.S)
        if m:
            head, body = plain(m.group(1)), plain(m.group(2)).lstrip(' .-—')
        else:
            head, body = plain(it)[:34], plain(it)
        cards.append(f'<div class="card"><h4>{esc(head)}</h4><p>{esc(body)}</p></div>')
    return f'<div class="cards3">{"".join(cards)}</div>'


def parse(path):
    raw = open(path).read()
    # front matter
    meta = {}
    for line in raw.split('\n'):
        m = re.match(r'\|\s*\*\*(.+?)\*\*\s*\|\s*(.+?)\s*\|\s*$', line)
        if m:
            meta[m.group(1).strip().lower()] = m.group(2).strip()
    title_line = next((l for l in raw.split('\n') if l.startswith('# ')), '# untitled')
    full_title = title_line[2:].strip()
    if ' — ' in full_title:
        name, tagline = full_title.split(' — ', 1)
    else:
        name, tagline = full_title, ''
    # sections
    body = raw.split('\n## ', 1)[1] if '\n## ' in raw else ''
    chunks = ('## ' + body).split('\n## ') if body else []
    sections = []
    for i, ch in enumerate(chunks):
        ch = ch.strip()
        if not ch:
            continue
        first, _, rest = ch.partition('\n')
        title = first.replace('## ', '').strip()
        sections.append((title, rest.strip()))
    # provenance
    prov = ''
    m = re.search(r'^\*Evidence provenance:(.*?)\*$', raw, flags=re.M | re.S)
    if m:
        prov = 'Evidence provenance:' + m.group(1)
    return meta, name.strip(), tagline.strip(), sections, prov


def render(path):
    meta, name, tagline, sections, prov = parse(path)
    slug = os.path.basename(path)[:-3]
    tldr_text = ''
    for t, c in sections:
        if 'tl;dr' in t.lower():
            tldr_text = c
            break
    deck = ' '.join(re.sub(r'<[^>]+>', '', md(tldr_text)).split())
    deck = re.split(r'(?<=[.!?])\s', deck)[0][:230] if deck else ''

    flags = re.findall(r'FLAG\{[^}`]{1,200}\}', meta.get('flag', '') + ' ' + meta.get('flags', ''))
    flags = list(dict.fromkeys(flags))
    mission = plain(meta.get('mission', ''))
    category = plain(meta.get('category', ''))
    difficulty = plain(meta.get('difficulty', ''))
    target = plain(meta.get('target', ''))
    if len(target) > 34:
        target = target.split(' — ')[0]

    out = []
    out.append(f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>{esc(name)} — ADF CSA 2026 CSC</title>
<link rel="stylesheet" href="../style.css"></head><body><div class="page">
<div class="hero">
  <div class="badge"><span class="dot"></span>ADF CSA 2026 CSC · {esc(category.split('(')[0].strip() or 'Write-up')}</div>
  <h1>{esc(name)}</h1>
  <div class="tagline">{esc(tagline)}</div>
  <div class="deck">{esc(deck)}</div>
  <div class="stats">
    <div class="stat"><div class="k">Mission</div><div class="v">{esc(mission or '—')}</div></div>
    <div class="stat"><div class="k">Category</div><div class="v">{esc(category.split('(')[0].strip() or '—')}</div></div>
    <div class="stat"><div class="k">Difficulty</div><div class="v">{esc(difficulty or '—')}</div></div>
    <div class="stat"><div class="k">Target</div><div class="v">{esc(target or '—')}</div></div>
  </div>
</div>''')

    for title, content in sections:
        key = section_icon(title)
        low = title.lower()
        if 'tl;dr' in low:
            out.append(f'<section><h2><span class="tile blue">◎</span>TL;DR</h2>'
                       f'<div class="callout info">{blocks_to_html(content, "summary")}</div></section>')
        elif low.startswith('the brief'):
            qt = re.findall(r'^>\s?(.*)$', content, flags=re.M)
            rest = re.sub(r'^>.*$', '', content, flags=re.M)
            quote = esc(plain(' '.join(q.strip() for q in qt if q.strip())))
            out.append(f'<section><h2><span class="tile amber">!</span>The Mission</h2>'
                       f'<div class="card"><div class="lead"><span class="ico">⚠</span>Challenge description</div>'
                       f'<blockquote><p>{quote}</p></blockquote>'
                       f'<div class="meta-strip">{esc(plain(" ".join(rest.split())))[:300]}</div></div></section>')
        elif 'capturing the flag' in low:
            code = re.search(r'```[a-z]*\n(.*?)```', content, flags=re.S)
            body = code.group(1).strip() if code else content
            chips = ''.join(f'<div class="flagchip">{esc(f)}</div>' for f in flags) or f'<div class="flagchip">{esc(body[:120])}</div>'
            rest = re.sub(r'```.*?```', '', content, flags=re.S).strip()
            out.append(f'<section><h2><span class="tile green">⚑</span>Capturing the flag</h2>'
                       f'<div class="kill"><h3>The kill shot</h3>'
                       f'<pre class="file"><div class="bar"><span class="dots"><i></i><i></i><i></i></span>'
                       f'<span>{esc(slug)} · result</span></div><code>{esc(body)}</code></pre>'
                       f'<div class="out"><span class="lbl">Output</span>{chips}</div>'
                       f'<p class="note">{esc(plain(" ".join(rest.split()))[:260])}</p></div></section>')
        elif 'how we solved it' in low or low.startswith('reasoning'):
            out.append(f'<section><h2><span class="tile">◈</span>Conclusion — how we solved it</h2>'
                       f'<div class="card"><div class="lead"><span class="ico">▸</span>The attack chain, in reasoning order</div>'
                       f'{chain_list(content)}</div></section>')
        elif 'defending' in low:
            out.append(f'<section><h2><span class="tile green">⛨</span>Lessons learned — defending this</h2>'
                       f'{cards3(content)}</section>')
        elif 'traps' in low:
            out.append(f'<section><h2><span class="tile red">⚠</span>Traps and gotchas</h2>'
                       f'<div class="callout road"><div class="lead"><span>✕</span>What bites</div>'
                       f'{blocks_to_html(content, "traps")}</div></section>')
        elif 'didn' in low:
            out.append(f'<section><h2><span class="tile amber">⚠</span>{esc(title)}</h2>'
                       f'{blocks_to_html(content, "negative-results")}</section>')
        elif 'breakthrough' in low:
            first, _, rest = content.partition('\n\n')
            out.append(f'<section><h2><span class="tile amber">⚡</span>{esc(title)}</h2>'
                       f'<div class="callout"><div class="lead"><span>⚡</span>The decisive observation</div>'
                       f'{blocks_to_html(first, "breakthrough")}</div>{blocks_to_html(rest, "breakthrough")}</section>')
        elif 'investigation' in low or 'exploitation' in low:
            out.append(f'<section><h2><span class="tile">{"⚗" if "investigation" in low else "⚒"}</span>{esc(title)}</h2>'
                       f'{steps_html(content)}</section>')
        elif 'tags' in low:
            tags = [t.strip().strip('`') for t in re.findall(r'`([^`]+)`', content)]
            pills = ''.join(f'<span>{esc(t)}</span>' for t in tags)
            out.append(f'<section><h2><span class="tile">#</span>Tags</h2><div class="tags">{pills}</div></section>')
        elif 'chain' in low and 'at a glance' in low:
            out.append(f'<section><h2><span class="tile">⌗</span>{esc(title)}</h2>'
                       f'{blocks_to_html(content, "chain")}</section>')
        else:
            icon, tile = ICONS.get(key or '', ('▸', ''))
            out.append(f'<section><h2><span class="tile {tile}">{icon}</span>{esc(title)}</h2>'
                       f'{blocks_to_html(content, title.lower().replace(" ", "-")[:20])}</section>')

    footer_q = '"' + deck[:110] + ('…"' if len(deck) > 110 else '"')
    out.append(f'''<footer>
  <div class="quote">{esc(footer_q)}</div>
  <div>ADF CSA Cyber Skills Challenge 2026 (CSC) · Write-up by SaltyHash8334</div>
</footer>
</div></body></html>''')

    dest = os.path.join(OUT, slug + '.html')
    open(dest, 'w').write('\n'.join(out))
    return dest


if __name__ == '__main__':
    import glob
    files = sorted(glob.glob(os.path.join(SRC, '*.md')))
    for f in files:
        print('built', render(f))
    print('total', len(files))
