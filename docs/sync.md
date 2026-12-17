# Sync and recovery

## Sync

Optional, end-to-end encrypted, through any S3 bucket that honours conditional writes
(AWS S3, RustFS, …). Every device has its own key; nothing secret is ever copied between
devices by hand. In the desktop app: **⋯ → Set up sync…** at the bottom of the sidebar; then the status line
above it shows the last sync (click it to sync now, or on a failure to see what went wrong). Or on the CLI:

```sh
riegel sync init --endpoint https://s3.eu-central-1.amazonaws.com --region eu-central-1 \
  --bucket my-bucket --prefix riegel/ --access-key-id AKIA…   # secret key is prompted for
riegel sync pair            # on a synced device: a one-time pairing code (--qr: as QR code); the app: ⋯ → Connect a device…
riegel sync join            # on the new device: paste it, then type the 6 digits it shows on the first one
riegel sync                 # sync now; `sync status`, `sync off`
riegel sync devices         # list devices; `sync remove-device <name>` cuts one off
```

The protocol, its threat model and the tests behind each claim: [docs/sync-protocol.md](sync-protocol.md).

- Uploaded: one object `<prefix><vault id>.json` with the entries, deletions and the device list,
  encrypted with the current sync key, which is wrapped for each device's public key. Not
  uploaded: the master password, the local key, device private keys, the S3 settings.
- Each device has its own master password and local key; `riegel rotate-key` replaces only that
  local key. `riegel sync rotate` replaces the shared sync key for all devices.
- The pairing code is valid for 10 minutes and one device; it holds no vault key and no S3 secret,
  and nobody joins unless you type the code their screen shows. Pairing transfers the S3 settings
  (credentials included) to the new device, sealed to its key.
- `remove-device` switches everyone else to a new sync key in the same write: the removed device
  can't read anything afterwards. Devices and recovery kits it added are listed and kept unless you
  remove them with it (`--with-added`). It keeps its old copy, and with the bucket's access key it can
  still delete or overwrite the synced copy (the others then report it and change nothing): replace
  the access key at the provider to cut it off completely.
- `riegel sync recovery-kit` prints a string (and QR code) that recovers the vault on a new device
  with `riegel sync recover` when all devices are lost. It is as sensitive as the vault (it holds the
  S3 credentials); it is a device in the list, so remove it like one. Make a new kit after removing a
  device: a device removed after the kit was made can trick a recovery with an old copy.
- `riegel sync repair` replaces a damaged, rolled back or missing synced copy with this device's
  vault, after a typed confirmation. Sync never does that on its own.
- Conflicts are resolved per field: edits of different fields on two devices both survive. Of the
  same field, the edit with the higher revision wins (each edit counts one past the edits its
  device had seen). Only when both have the same revision, because two devices changed it without
  seeing each other's change, does a fixed order of the devices decide, the same on every device
  (the clocks play no part). The other value stays in the history, flagged.
- The endpoint must be `https` (plain `http` only for `localhost`). Redirects are not followed.
- `init` first checks with a test object that the bucket rejects stale conditional writes, and
  refuses otherwise or when the bucket already has this vault. Works without `s3:ListBucket`.
- Vaults synced by an older version upgrade on the first sync of a device with this version; the
  other devices then pair again (their local data stays). On the upgraded device the old shared
  key stays its local key: run `riegel rotate-key` there if an old join string may have leaked.
- `sync off` waits for a running sync, so nothing is uploaded after it returns. It forgets this
  device's sync keys; turn it back on by pairing again.
- `add`, `rm`, `match-mode`, `set-otp`, the desktop app and the browser host sync automatically when
  set up; a failed sync only warns. `passwd` and `rotate-key` stay local.

Sync is per vault: each vault has its own id, keys and remote object. Only the vault in use
syncs. To join a second vault on another device: `riegel vault add Work`, `riegel vault use Work`,
`riegel sync join`. Several vaults may share one bucket and prefix.

## History and Recently deleted

Every change is kept per field, so an older version can be brought back:

```sh
riegel history GitHub              # newest first; --reveal shows the values
riegel restore GitHub --to 2       # makes version 2's values current again
riegel deleted                     # deleted entries and the days left
riegel undelete GitHub
```

In the apps: entry **⋯ → History…** (Mac and iPhone). A version shows name, website, username
and matching; password, one-time code, notes (people keep secrets there too) and fields from a
newer version stay hidden until revealed. **Restore this version** asks first. **Recently deleted** is in the sidebar's **⋯** menu on
the Mac and in the vault menu on the iPhone.

- The 10 newest versions of each field are kept; older ones are dropped.
- A deleted entry stays restorable for 90 days, then it is purged on every device. A purge is
  final: it can't be undone, and an edit made elsewhere later doesn't bring the entry back.
- **Set aside**: changes a sync had to remove from this device (for example values only a removed
  device had, or edits to an entry purged meanwhile) are not deleted but kept on this device for 90
  days, with one notice in the sync status line. They show in the history and in **Set aside** (in
  the same menu, only while there is something), and restoring one brings it back as a normal
  change. Set-aside changes never sync.
