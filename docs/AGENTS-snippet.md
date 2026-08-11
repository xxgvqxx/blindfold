# Paste into a project's CLAUDE.md / AGENTS.md when Blindfold manages its secrets

## Secrets are brokered by Blindfold

- Never ask the user to paste API keys, tokens, or connection strings into chat.
  Use the `blindfold` MCP tools instead; if a secret is missing, call
  `secrets_request` and the user will provide it through a native dialog.
- Reference secrets by name (`secrets_list`). No tool returns values; output
  showing `«secret-name»` is redaction working as intended.
- For SQL use `db_query`/`db_schema` with a registered alias — never construct
  or ask for a connection string.
- For platform env vars use `env_pull`/`env_set`/`env_diff`/`env_push`
  (Vercel/Railway). Stage first, push after; production pushes will prompt the
  user for approval.
- For provider CLIs use `cli_run` (registered, pinned CLIs only). Call
  `policy_explain` first if unsure whether an operation needs approval, and
  never treat a denial as an error to work around — the user said no.
- Run dev servers/builds through `env_run` so the project env is injected
  without a plaintext .env on disk.

Do not read, write, or recreate `.env` files in this repo.
