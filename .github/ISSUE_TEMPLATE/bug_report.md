---
name: Wrong or missing result
about: pqc-check reported something the ssh log does not support, or failed
labels: bug
---

**Before posting:** the raw data contains host names, IP addresses, user
names, host key fingerprints and your ssh configuration. Remove what you do
not want to make public. Security issues: see [SECURITY.md](../../SECURITY.md),
not here.

## Versions

- `pqc-check --version`:
- `ssh -V`:
- OS / distribution:

## Command

```
pqc-check ssh ...
```

## What pqc-check reported

```
(table or --json output)
```

## What you expected, and why

(e.g. the log line that shows a different algorithm)

## Raw data

Run again with `--raw-dir DIR` and attach `ssh-vv.log`, `ssh-G.txt` and
`report.json` from `DIR` (after removing private details).
