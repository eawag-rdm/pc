---
title: "Documentation"
linkTitle: "Docs"
lede: "pc (Package Checker) checks a research data package before it is published. These pages explain how to run it, how to configure it and how to read its results."
---

pc comes as two programs that share one configuration file and one set of checks:

- `pc` is the command-line tool. You run it yourself on a folder or on a CKAN package.
- `pc-server` is an HTTP server. The data portal calls it to analyse one CKAN package per request.

Both come as one self-contained file per release, and both also run in Docker with a faster PDF reader. [Ways to run pc](getting-started/#ways-to-run-pc) compares them.

If you are new, read the pages in order. If you run pc already, go straight to the page you need.
