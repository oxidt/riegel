# Secrets for agents

Choose **Agent access on this device** in the Mac app for each entry. **Off** is the default.
It excludes the entry from agent access. If you used `riegel run` before per-entry controls, select
**Environment** for each trusted entry after upgrading.
The setting stays in the encrypted local vault. Sync and offline backups exclude it.

## Proxy only

Use the CLI inside the [signed Mac app](setup.md#signed-setup-on-macos). The active vault must be under
`~/Library/Application Support/riegel/`. Clear `RIEGEL_VAULT` and `RIEGEL_CONFIG_DIR`
before running a request. The broker refuses custom vault paths outside that directory.

Save the token in **Password** without the `Bearer` prefix. Select **Proxy only** and
choose a provider. Allow each action separately. Each API read sends this token to the
displayed host. Allowing one action never authorizes other actions.

### Discover actions

Run `riegel capabilities` to see which commands are configured on this Mac.
`riegel capabilities --json` returns the same templates as a JSON array.
Discovery asks for approval and makes no API calls. Supply repository names and
custom targets separately. The list omits entry names, targets, fields and credentials.

### Cloudflare

Use a Cloudflare user token for `api.cloudflare.com`. **Allow token verification** checks whether the token is
active. **Allow listing zone names** requires Zone Read and returns the first page of
names. A successful verification does not guarantee permission to list zones.

```sh
riegel request cloudflare verify
riegel request cloudflare zones list
```

### GitHub

Use a fine-grained token for `api.github.com` limited to one repository. Enter `owner/repo`, then
allow repository details (name, private flag and default branch), issue titles
([Issues read permission](https://docs.github.com/en/rest/issues/issues#get-an-issue)), or both.

```sh
riegel request github repo get acme/shop
riegel request github issue get acme/shop 42
```

### Test or revoke an action

**Test connection** runs the saved action after approval and reports only whether it
succeeded. For issue titles, enter an existing issue number first. Check the URL and
vault before approving. **Remove** revokes one action while keeping raw reads blocked.
After changing the token, allow the actions again.

### Temporary approval

`riegel request` always asks once per call. For repeated reads, keep one CLI process open.

```sh
riegel session --for 15m cloudflare zones list
```

The prompt names the duration and exact read. The first result appears immediately
after approval. Send `run` followed by a newline on stdin for each fresh result.
Close stdin (Ctrl-D in a terminal) to finish. Keep the pipes private. Anyone with
access to them can repeat the read and see its results.

Choose `15m` or `1h`. Access ends after five idle minutes, a failed read,
**Lock Riegel**, a disconnect, or a detected change to the active vault or its
file. The desktop's idle timer is separate. A new process needs fresh approval.
To change the action, path, repository or issue number, start a new session.

### Custom GET

Enter a trusted lowercase public hostname, an exact path and up to eight scalar JSON
fields. Use dots for nested keys and `[]` once per field to read values from a list.
Click **Bind endpoint** for each path on the same host. For example, the Cloudflare
zone preset uses `success, result[].name` and also works with the original command.

```sh
riegel request api.cloudflare.com GET /client/v4/zones
```

An example result is `{"success":true,"result[].name":["example.com"]}`. Missing fields,
whole objects and unselected arrays fail closed. Results are limited to one response page,
a 1 MiB body and less than 64 KiB of output. Requests use HTTPS on port 443 and accept
no redirects, query strings, wildcards or caller headers.

All requests use the signed app's sandboxed XPC service. Each process checks the other's
signature. The CLI has no fallback that decrypts the token. The broker checks the encrypted
binding after approval, so an unmatched request can still trigger a prompt. Treat returned
data as untrusted. A malicious API can encode credentials in an allowed field.
Exit codes are 1 for request or response errors, 125 for refusal and 126 for failed or cancelled approval.

On this Mac, **Proxy only** blocks `run`, `get`, CLI reveals and password fills in the browser
and AutoFill. Deleting the entry removes the binding. Bind it again after restoring.
**Off** and **Environment** allow ordinary credential reads again. The desktop app can still
manage the token. Older clients and other devices do not enforce this Mac's settings.
Anyone who can run the signed CLI can request an approval. Review each prompt carefully.
The service still runs under your account. Protect your master password and backups.

## Environment

`riegel run` passes the fields you approve directly to a command through its environment.
Each run still needs approval. The command can read, store, or send those values.
The approval shows the command, its fields, working directory, and time limit.
Agent approvals use the same order.

1. The vault's Keychain item, when Touch ID is turned on for it (`riegel biometric enable`): the
   Touch ID sheet, or, when the item allows it (`riegel biometric enable --allow-password`) and no
   sensor is usable (lid closed), the system sheet asking for the Mac login password.
2. When there is no item, or Touch ID can't be used right now: a registered YubiKey that is
   plugged in (`riegel yubikey add`). A window shows the same sentence and `Touch your YubiKey to
   approve.`, with Cancel (or Escape).
3. Otherwise it refuses (125) and says what is missing. Never the master password.

Cancel at any step ends it (126); it never goes on to the next one, and neither does a check that
was made and failed (a finger that didn't match, a wrong Mac password). Only a key that is not
registered for the vault plugged in, or a YubiKey window that can't come to the front, counts as
nothing to ask (125).

```sh
riegel run [--for 10m] --env NAME=ENTRY[:FIELD] [--env …] -- COMMAND [ARGS…]
```

To read an issue in a private GitHub repository, store a fine-grained token for that repository
with read-only Issues permission in the password field of `shop-issues-read`.
[GitHub’s endpoint permissions](https://docs.github.com/en/rest/issues/issues#get-an-issue)

```sh
riegel run --env GH_TOKEN=shop-issues-read -- gh api repos/acme/shop/issues/42 --jq .title
# Riegel is trying to give "shop-issues-read" password as GH_TOKEN from the vault "Personal"
# to "/opt/homebrew/bin/gh api repos/acme/shop/issues/42 --jq .title" in "/Users/me/workspace/shop". Command time limit: 10 minutes.
```

- `ENTRY` is an entry's name exactly as stored (case matters; no partial match; an id is never
  looked up, a name that looks like one is just a name) and must name one entry. `FIELD` is
  `password` (default), `username` or `otp`.
- The program is looked up in `PATH` before the sheet (the first file you may execute); the sheet
  shows that path, and exactly that file is started, with that path as its `argv[0]`. Arguments are
  shown shell-quoted; the working directory as its full path.
- What the sheet shows must be shown exactly, or it is refused before the sheet: the command, the
  folder and a vault path only plain ASCII; entry and vault names only letters, digits (not
  right-to-left scripts) and ASCII punctuation; nowhere `"`. Also refused: a command longer than
  200 characters (put it in a script), a sheet longer than 400. An argument that is not valid UTF-8
  is a usage error (exit 2).
- `--for` takes `<n>s`, `<n>m` or `<n>h`. When it is up, the command's process group and the
  command itself get SIGTERM, and SIGKILL 5 s later; ending after the limit counts as time up. When the command exits, the rest of its group is stopped the same way.
  SIGINT, SIGTERM, SIGHUP and SIGQUIT to `riegel run` are passed on to the group.
- Riegel reads the selected vault fields. Running a command does not change or sync the vault.

Exit codes: the command's own; 122 the command succeeded but output forwarding failed or
didn't finish within five seconds per stream after exit (check the result before retrying);
123 `riegel run` lost track of the command, which may still be
running (it is not signalled); 124 time is up; 125 refused, nothing given (nothing can approve it:
no Touch ID item or no usable sensor, and no registered YubiKey plugged in; an entry name that
isn't exactly one entry, Environment access missing, an empty field, something the approval can't show exactly); 126 not
approved; 127 the program was not found or could not start.

- The entry named is the entry given, and the command shown is the command started.
- Riegel uses your shell's `PATH` to find the program. The command starts with just
  `PATH=/usr/bin:/bin`, a private temporary `HOME` and the approved variables. Both names
  are reserved. Tools that depend on other exported settings
  or helpers outside that path may need explicit arguments.
- Riegel replaces exact copies of approved values with `[REDACTED]` in stdout and stderr.
  It filters each stream separately. Encoded values, pieces split between streams, files and
  network traffic can still expose credentials. Use scoped tokens and trusted commands.
  The time limit stops the command. A copied API key remains usable until it expires or is revoked.
- Keep reading both streams until Riegel exits. A slow reader can lose output after the command
  finishes. A blocked stderr can also delay the warning and exit even after the forwarding timeout.
- Other programs running as you can read the command's environment.
- The copies of the values that `riegel run` hands to the command are not wiped from its memory.
- A command that reads from the terminal is stopped: it runs in its own process group, not the
  terminal's.
- Ctrl-Z suspends `riegel run`, not the command. Two different signals within 50 ms may be passed
  on as one.

What the sheet protects against: it tells you what an agent asked for, so a request you didn't
expect, or one that gives more than the task needs, is visible before anything is released. It is
not a defence against a program already running as you that deliberately races it: such a program
can replace the executable or the vault file while the sheet is open, point `RIEGEL_CONFIG_DIR` at
another registry so a different vault has the name you expect, or change a script the command loads.
The sheet shows the request and does not vouch for the machine it runs on.

- The YubiKey window is an ordinary app window shown by `riegel` itself, not a system sheet; a
  program running as you can draw over it or talk to the key itself.
- The keys are touch only (no PIN): whoever has the key at hand approves.
- A key that stops answering over USB can keep Cancel waiting until the key's own timeout; Ctrl-C
  ends it.
- With `--allow-password`, anyone who knows the Mac login password can open the vault on this Mac.

Every other command that unlocks (e.g. `riegel get`) shows the same window with its own sentence
(`Riegel is trying to read the password of the entry matching "stripe".`) when it uses a YubiKey,
and still falls back to the master password.

Not yet: approving on an Apple Watch. A Magic Keyboard with Touch ID works without changes (it is
Touch ID). Approving on the iPhone with Face ID is planned.
