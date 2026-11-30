@AGENTS.md

Claude Code notes:

- Read [AGENTS.md](AGENTS.md), then [docs/THE_Z23_WAY.md](docs/THE_Z23_WAY.md), then one section of [docs/dev/DEVELOPING.md](docs/dev/DEVELOPING.md) (`grep -n '^## ' docs/dev/DEVELOPING.md`). Skills `.claude/skills/` (`z23-dev`, `z23-lane`) route there. Plugins: `.claude/plugin` (volunteer `z23-work` loop, local) and `.claude/plugin-fleet` (opt-in fleet adapters).
- Nested `CLAUDE.md` files import the `AGENTS.md` beside them and load when you work in that directory.
- Skills and plugins grant no extra consensus, custody, datadir, deployment or evidence authority.
