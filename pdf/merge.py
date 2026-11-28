#!/usr/bin/env python3
"""Merge the per-challenge PDFs into one book, in README index order."""
import os, re, subprocess

PDF = '/home/davey/csc-wu/build/pdf/pdfout'
readme = open('/home/davey/csc-wu/build/out/README.md').read()
order = re.findall(r'\| \d+ \| \[[^\]]+\]\(writeups/([a-z0-9\-]+)\.md\)', readme)
files = [f'{PDF}/{s}.pdf' for s in order]
missing = [f for f in files if not os.path.exists(f)]
if missing:
    raise SystemExit('missing: ' + ', '.join(missing))
out = f'{PDF}/ADFCSA-2026-CSC-Write-Ups.pdf'
subprocess.run(['pdfunite', *files, out], check=True)
info = subprocess.run(['pdfinfo', out], capture_output=True, text=True).stdout
for line in info.split('\n'):
    if line.startswith(('Pages', 'File size', 'Page size')):
        print(line)
print('merged', len(files), 'documents ->', out)
