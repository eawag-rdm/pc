---
title: "Rules"
weight: 40
lede: "A rule is one named use of a check. It sets which check runs, on which files, with which parameters, and what the depositor is told when the check finds something."
---

## What a rule is

pc has ten [checks](../checks/). Rules decide how they are used. Each rule has a name, and each finding names the rule that produced it.

A check that takes parameters can have several rules. For example, one keyword rule can look for hard-coded paths in every file while a second one looks for other words in one folder.

A check without a rule still runs. pc adds a rule named `default:<CheckName>` with the check's built-in settings, so deleting a rule does not switch a check off. There are two exceptions:

- `IsFreeOfKeywords`, `IsValidName` and `HasReadme` need a rule. Without one, pc does not start.
- `IsFreeOfSecrets` and `IsNotPublisherPDF` are off unless you declare a rule for them. A declared rule runs unless it sets `enabled = false`.

## A first rule

Rules are written in `pc.toml`, one `[[rule]]` table per rule. The CLI and the server read the same file.

```toml {title="pc.toml"}
[[rule]]
name  = "sensitive-content"
check = "IsFreeOfKeywords"
  [[rule.params]]
  keywords = ["/home/", "/Users/", "C:\\Users\\", "Q:"]
  info     = "Hardcoded file paths detected"
  [[rule.params]]
  keywords = ["admin", "root", "superuser"]
  info     = "Administrative accounts detected"
```

This rule runs the keyword check on every file and every archive member. It has two parameter groups. Each group reports with its own `info` text. In the demo package it produces these two findings:

{{< demo file="result.json" start="\"name\": \"export_log.txt\"" before="1" until="    }," dedent="4" lang="json" title="JSON: one entry of \"files\"" >}}

## Keys

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | The rule's name. It must be unique in the file. The prefix `default:` is reserved. |
| `check` | string | required | The check the rule runs, for example `HasOnlyASCII`. |
| `scope` | list of strings | the check's own | Where the rule runs: `file`, `archive-file-list`, `archive-member`, `repository`. |
| `subject` | string | depends on scope | `"name"` or `"path"`: the string the patterns are matched against. |
| `include` | list of regex | all files | Only matching files are checked. |
| `exclude` | list of regex | none | Matching files are left out. Exclude wins over include. |
| `ignoreCase` | bool | `false` | Match the patterns without regard to case. |
| `enabled` | bool | `true` | `false` stops the rule from running. It is still validated. |
| `message` | string | none | Text for the depositor, shown with the rule's findings in every output. |
| `priority` | string | `"should"` | How urgent the rule's findings are: `"must"`, `"should"` or `"recommended"`. See [The priority](#the-priority). |
| `[[rule.params]]` | table | none | The check's own parameters. Repeat the table for several groups. `[rule.params]` with single brackets is the same for one group. |

Which parameters a check takes is listed with each check under [Checks](../checks/).

## Scope

A scope is a stage of the scan. pc has four:

| Scope | What the check sees |
|---|---|
| `file` | One collected file or folder: its name, and for `IsFreeOfKeywords` and `IsNotPublisherPDF` its content. |
| `archive-file-list` | One entry of an archive's list of members: its name and path, not its content. |
| `archive-member` | The content of an archive member. |
| `repository` | The whole package at once. |

Each check serves a fixed set of scopes. `HasOnlyASCII`, for example, serves `file` and `archive-file-list`. If you leave `scope` out, the rule runs at all scopes of its check. That is what you want in most cases.

Set `scope` to run a rule at fewer scopes, for example a name check on collected files but not on archive members:

```toml
[[rule]]
name  = "ascii-names"
check = "HasOnlyASCII"
scope = ["file"]
```

Naming a scope that the check does not serve, or naming a scope twice, is an error.

## Subject: name or path {#subject}

`subject` sets what the patterns in `include` and `exclude` are matched against: the file's name or its path.

For `scripts/clean_profiles.R` the name is `clean_profiles.R`. The path is the whole string, relative to the scanned location. For an archive member, the path is the member's path inside the archive.

Try it with the files of the demo package. Change the pattern or the subject and see which files the rule would select.

{{< tester pattern="^scripts/" subject="path" hint="With `subject = \"path\"`, `^scripts/` selects the three files in the `scripts` folder. With `subject = \"name\"` it selects nothing, because a file name contains no slash." >}}
docs/notes.txt
docs/report final (2).pdf
Messdaten_Zürichsee.csv
notes.txt
scripts/.Rhistory
scripts/clean_profiles.R
scripts/upload.py
{{< /tester >}}

If you set `subject`, it applies to every scope the rule runs at. If you leave it out, the default depends on the scope:

| Scope | subject = "name" | subject = "path" | Default |
|---|---|---|---|
| `file` | the file's name | its path, relative to the scanned location | name |
| `archive-file-list` | the member's base name | the member's path in the archive | name |
| `archive-member` | the member's base name | the member's path in the archive | path |
| `repository` | the file's name | its relative path | path |

For a CKAN package there are no folders. The name and the path of a resource are both its resource name.

To limit a rule to one folder, match on the path. This rule is a second rule of the keyword check. It looks for one more word, in the `scripts` folder only:

```toml {title="pc.toml"}
[[rule]]
name     = "script-paths"
check    = "IsFreeOfKeywords"
priority = "recommended"
scope    = ["file"]
subject  = "path"
include  = ["^scripts/"]
message  = "Use paths relative to the package in scripts."
  [[rule.params]]
  keywords = ["data/raw/"]
  info     = "Path outside the package"
```

Added to the demo configuration, it reports one more finding:

```json {title="JSON: the new entry of \"files\""}
{
  "name": "clean_profiles.R",
  "path": "scripts/clean_profiles.R",
  "findings": [
    {
      "check": "IsFreeOfKeywords",
      "rules": [
        "script-paths"
      ],
      "priority": "recommended",
      "message": "Path outside the package 'data/raw/'"
    }
  ],
  "skipped": [],
  "incomplete": []
}
```

pc also adds a warning, because both keyword rules now run on the files in `scripts` and look for different words. Here that is intended; see [Warnings about rules](#warnings-about-rules).

```text {title="pc -plain, last lines"}
=== Diagnostics ===
  WARNING rules "sensitive-content" and "script-paths" of check IsFreeOfKeywords (scope file) select overlapping files and scan for different things, so a file both admit can be reported twice
```

## Include and exclude

Patterns are RE2 regular expressions. A pattern matches anywhere in the subject unless you anchor it with `^` or `$`. Matching is case-sensitive unless `ignoreCase = true`.

- Without `include`, or with an empty list, every file is selected.
- `exclude` wins over `include`.
- The same pattern in both lists is an error.
- At `archive-member` scope, the patterns select members, not archives. Every archive is opened, and the patterns decide which members are read.
- At `repository` scope, the patterns narrow the set of files the check looks at. `HasReadme` then looks for the readme only among the selected files.

{{< note kind="warn" title="Parameters are not patterns" >}}
`keywords`, `disallowed_names` and `readme_names` are literal strings. `"pass.*"` finds the text `pass.*` and nothing else. Keywords are matched without regard to case.
{{< /note >}}

## Parameters

`[[rule.params]]` holds the settings of the check itself. pc checks them when it starts: an unknown parameter or a value of the wrong type is an error.

Repeat the table to give one rule several groups, as in the first example. `IsFreeOfKeywords` and `IsValidName` accept several groups. The other checks take one group or none.

## Several rules for one check

Two rules of one check must differ in what they look for. pc compares the parameters, not the patterns:

- Two keyword rules with different `keywords` are fine, also when they select the same files. A file that both select can then get a finding from each.
- Two rules of one check with the same parameters, at the same scope, are refused. They would be one scan that reports under two names.
- A check without parameters, such as `HasOnlyASCII`, can therefore have only one rule per scope. Two rules with different `include` lists do not help. Put both patterns into one rule instead.
- `HasReadme` takes exactly one rule, because that rule defines what counts as the readme.
- A rule with `enabled = false` counts in this comparison.

pc compares what is written, because it cannot know whether two different patterns select the same files. Spellings that mean the same do not make two rules different: a missing key and an empty list (`include = []`), the order of the scopes, a missing `scope` and the check's own scopes written out, a missing `subject` and its default written out.

This is the error for a second `HasOnlyASCII` rule named `broken` that has no key besides `name` and `check`:

```text {title="error message"}
Invalid config: rule "broken": resolves to the same rule as "ascii-names"; remove one
check "HasOnlyASCII": rules "ascii-names" and "broken" both drive its only scan (no parameters declared); one rule per scope
```

If the second rule has its own `include` list, only the second line is reported.

## The message

`message` is for the person who has to fix the package. Say what to do. pc shows the text with the rule's findings in the terminal view, in `-plain` output, in the HTML report and in the JSON from the CLI and the server.

```toml
[[rule]]
name    = "no-junk-files"
check   = "IsValidName"
message = "Delete tool and editor files before you publish the package."
```

In the JSON the message is part of the rule's entry in `rules`. The demo configuration sets a message on four rules:

{{< demo file="result.json" start="  \"rules\": [" until="  ]," dedent="2" lang="json" title="JSON: \"rules\"" >}}

`message` is fixed text for the whole rule. The text of each single finding comes from the check and cannot be changed, except for the `info` of a keyword group.

## The priority

`priority` tells the depositor how urgent the rule's findings are, so that they can tell what blocks publication from what is advice. There are three levels, most urgent first:

| Value | Shown as |
|---|---|
| `"must"` | Must fix |
| `"should"` | Should fix |
| `"recommended"` | Recommended to fix |

```toml
[[rule]]
name     = "secret-scan"
check    = "IsFreeOfSecrets"
priority = "must"
```

- A rule without `priority` is `"should"`, and so are the built-in `default:` rules.
- The priority belongs to the rule, not to the check. Two rules of one check can have different priorities.
- A finding that several rules produced has the most urgent of their priorities.
- Every output shows the priority with each finding and counts the findings per priority. The order of the findings does not change. See [Output format](../output/#priority).
- Two rules that differ only in their `priority` are still the same rule, and pc refuses them.

## Switching a rule off

`enabled = false` keeps a rule in the file without running it. pc still validates the rule at start, so an error in it is reported now and not on the day the rule is switched on again.

If a check has another rule that is enabled, the check still runs with that rule.

## What pc refuses to load

pc compiles all rules before it scans a file. It stops with an error that names each faulty rule if it finds:

- an unknown key, or a value of the wrong type;
- a `priority` other than `"must"`, `"should"` or `"recommended"`, an empty one included;
- an unknown check, an unknown scope, or a scope the check does not serve;
- a pattern that does not compile;
- a parameter the check does not know;
- two rules of one check with the same parameters at the same scope;
- a rule name that is used twice or starts with `default:`.

To test a configuration, run a scan without the terminal view:

```bash
./pc -config ./pc.toml -location ./my-data -plain
```

## Warnings about rules

After a completed scan, the CLI can add two kinds of warnings about the rules themselves. They appear in `warnings` of the JSON, in the HTML report, in the terminal view, and in a `=== Diagnostics ===` block of `-plain`. The server writes them to its log and not into the response.

- **A rule matched no file.** Often this is a typing error in a pattern, or a rule that is left over from an earlier version of the file.
- **Two rules of one check ran on the same file and look for different things.** The file can then be reported by both. Often this is intended. Change the patterns if one of the rules was meant for other files.

Both warnings are given for the scopes `file` and `archive-file-list` only.

This is the warning for a rule whose pattern `^notebooks/` matches nothing in the demo package:

```text {title="pc -plain, last lines"}
=== Diagnostics ===
  WARNING rule "notebook-todos" of check IsFreeOfKeywords (scope file) matched no file this run
```

A scan that was stopped early, for example by the time limit of the server, gives neither warning: it says nothing about the configuration.

## Converting an old configuration

Before rules, checks were configured in `[test.<CheckName>]` tables. pc no longer reads them and stops with `unknown top-level config key: test`. To convert such a file:

- `whitelist` becomes `include`, and `blacklist` becomes `exclude`.
- Each entry of `keywordArguments` becomes one `[[rule.params]]` table.

{{< note kind="warn" title="Check rules for archive members by hand" >}}
The old lists selected the archive by its own name and matched members as plain text without regard to case. A rule selects members only, and its patterns are case-sensitive regular expressions. A mechanical conversion can therefore scan more members than before, and pc reports no error.
{{< /note >}}
