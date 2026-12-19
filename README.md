# Kagi Skill

Give your coding agent draft-only access to Safe multisigs on Ethereum and Gnosis through [Kagi](https://app.kagi.sh).
Ask it to review balances, check the queue or prepare a public draft for your approval.
It never signs or executes Safe transactions.

## Install globally

Use Node.js 22 LTS or newer. The script has zero dependencies and needs no `npm install`.

```sh
npx skills add kagieth/skill -g
```

For a manual install in Codex, Cursor, Antigravity or OpenCode, run

```sh
git clone https://github.com/kagieth/skill.git ~/.agents/skills/kagi
```

For Claude Code, run

```sh
git clone https://github.com/kagieth/skill.git ~/.claude/skills/kagi
```

## Access and security

Open **Agents** in Kagi and give the agent the connection prompt. Compare the displayed codes
before approving access in your wallet. Never share an owner key or seed phrase.
The script uses a separate P-256 key per service and Safe to authenticate pairing and draft requests.
It checks the grant and current owners again when you confirm a preview.

Keys stay in `~/.local/state/kagi/agents` on Linux and macOS (or under `$XDG_STATE_HOME/kagi/agents`)
and `%LOCALAPPDATA%\kagi\agents` on Windows. Keep this directory private.
If you also use the Kagi CLI, finish pairing before listing agents there. The CLI scans every JSON file, including temporary sessions.
To revoke access, open **Agents** in Kagi and revoke the grant. Deleting local files alone leaves the grant in place.
