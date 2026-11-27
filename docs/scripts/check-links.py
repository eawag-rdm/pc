#!/usr/bin/env python3
"""Checks that every internal link, image, script, stylesheet and iframe in the
built site (public/) points at a file that exists, and every #fragment at an id.
Usage: python3 scripts/check-links.py [public-dir] [base-path]
base-path is the path part of the site's baseURL, default "/"."""
import html.parser, os, sys, urllib.parse

root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "public")
base = sys.argv[2] if len(sys.argv) > 2 else "/"


class Page(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.ids = [], set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        for key in ("href", "src"):
            if a.get(key):
                self.refs.append(a[key])


def parse(path):
    p = Page()
    with open(path, encoding="utf-8") as fh:
        p.feed(fh.read())
    return p


pages = {}
for d, _, files in os.walk(root):
    for f in files:
        if f.endswith(".html"):
            full = os.path.join(d, f)
            pages[full] = parse(full)

bad = 0
for path, page in sorted(pages.items()):
    if os.path.relpath(path, root).startswith("demo" + os.sep):
        continue  # the generated pc report is not part of the site's own pages
    for ref in page.refs:
        u = urllib.parse.urlsplit(ref)
        if u.scheme or u.netloc or ref.startswith(("mailto:", "data:")):
            continue
        target = path
        if u.path:
            p = urllib.parse.unquote(u.path)
            if p.startswith("/"):
                if not p.startswith(base):
                    print(f"{os.path.relpath(path, root)}: {ref} is outside {base}"); bad += 1; continue
                target = os.path.join(root, p[len(base):])
            else:
                target = os.path.normpath(os.path.join(os.path.dirname(path), p))
            if os.path.isdir(target):
                target = os.path.join(target, "index.html")
            if not os.path.isfile(target):
                print(f"{os.path.relpath(path, root)}: {ref} -> missing file"); bad += 1; continue
        if u.fragment and target.endswith(".html"):
            ids = pages[target].ids if target in pages else parse(target).ids
            if urllib.parse.unquote(u.fragment) not in ids:
                print(f"{os.path.relpath(path, root)}: {ref} -> missing id"); bad += 1

print(f"checked {len(pages)} pages, {bad} broken link(s)")
sys.exit(1 if bad else 0)
