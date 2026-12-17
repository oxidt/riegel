# Riegel

Riegel is a local password manager for logins, passkeys and one-time codes.
Use it offline or sync your devices through your own S3 bucket with end-to-end encryption.

On a Mac, a coding agent can read a GitHub issue title or check a Cloudflare token without seeing the token.
You approve the request and Riegel returns only the selected result.

**Source preview.** Try it with a disposable vault. There’s no public Mac build or published independent security audit yet.

[Try it on a Mac](#try-it-on-a-mac) · [Secrets for agents](#secrets-for-agents) · [Security](SECURITY.md) · [MIT license](LICENSE)

<img src="docs/screenshots/desktop/02-list.png" alt="Riegel for Mac showing logins in a demo vault" width="680">

## Try it on a Mac

You need Bash or Zsh, stable Rust and the Xcode command line tools. The demo creates a temporary vault without an Apple developer account.

```sh
git clone https://github.com/oxidt/riegel.git
cd riegel
source scripts/dev-env.sh
riegel-dev init
riegel-dev add Example --url https://example.com -u demo --generate
riegel-dev list
```

The first run compiles Riegel. Choose a throwaway master password and enter it again when prompted.
`riegel-dev list` should show the example login.

Run `riegel-dev` to open the desktop app. After quitting, run `riegel-dev-off` to delete the demo vault and restore your shell settings.

## Secrets for agents

Agent access starts **Off** for each entry. In the [signed Mac app](docs/setup.md#signed-setup-on-macos),
open a GitHub token entry, select **Proxy only** and allow issue titles for one repository.
For example, an agent can ask for the title of issue 42 in `acme/shop`.

```sh
riegel request github issue get acme/shop 42
```

Check the repository, issue number and vault before approving. **Environment** gives a command the credential itself.
Reserve it for commands you trust.

[Configure providers](docs/agents.md) · [Discover actions](docs/agents.md#discover-actions) · [Repeat a read](docs/agents.md#temporary-approval)

## Guides

| Topic | Guides |
| --- | --- |
| **Apps** | [Mac and browser setup](docs/setup.md) · [iPhone and AutoFill](ios/README.md) · [Windows CLI](docs/setup.md#windows-cli) |
| **Vaults** | [Import, backup and export](docs/setup.md#import-backup-and-export) · [Sync and recovery](docs/sync.md) |
| **Security** | [Security model](docs/security-model.md) · [Sync protocol](docs/sync-protocol.md) · [Report a vulnerability](SECURITY.md) |
| **Development** | [Build and test](docs/development.md) · [Distribution](docs/distribution.md) · [Changelog](CHANGELOG.md) |
