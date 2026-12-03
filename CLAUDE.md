# pqc-check

Read `PLAN.md` first: it is the agreed scope for v0.1 and the source of truth.

- Chat with the author in German. Code, README and commits in English. Plan notes may be German.
- Public project: only self-written code, local lab containers, synthetic data and public documentation. Nothing about the author's employer or its systems.
- The tool never modifies the user's files (known_hosts is copied to a temp file per run).
- Facts about SSH/OpenSSH must be checked against the source or the man pages; the author has answers cross-checked.
- Order of work: lab and raw logs first, then expected results, then fixtures/tests, then the parser.
- Git: gitflow. Work on `feature/<topic>` branched from `develop`, merge into `develop` with `--no-ff`. Never commit to `main`; it only receives releases (`release/*`, tagged).
- Commit only when asked.
