# Demo package

`demo-package/` is a small made-up data package. It exists to produce the example
output on the documentation website. `demo.toml` is the pc configuration used for it.

**The GitHub token in `demo-package/scripts/upload.py` is fake.** It was typed by
hand to look like a real token, so that the secrets scan has something to find.
It never gave access to anything. Do not report it and do not "fix" it: the demo
needs it. The other problems in the package (a non-ASCII name, spaces and
brackets in names, a `.Rhistory` file, a hard-coded path, no readme) are there on
purpose too.

`rules-example.toml` is the rule excerpt shown on the landing page.

To regenerate the files the website shows, run from the repository root:

```bash
docs/scripts/make-demo-report.sh
```

It needs Go and `betterleaks` on the PATH. It writes `report.html`, `plain.txt`
and `result.json` to `docs/static/demo/`. Commit them: the CI job builds the website
with Hugo only.
