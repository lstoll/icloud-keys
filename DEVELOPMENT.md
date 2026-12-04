# Development

How to build, run, and test both tools locally without cutting a release.

## Tests

```sh
go vet ./...
go test ./...
```

Tests use in-memory keychains and fake prompts, so they don't touch iCloud Keychain or trigger Touch ID. A few tests invoke `ssh-keygen` and skip if it's missing or too old (the `ssh-mldsa44-ed25519` import test needs OpenSSH 10.6+).

## Local builds

iCloud Keychain access depends on the app's signature and entitlements, so a plain `go build` or `go run` won't work. Build the signed `.app` bundle instead:

```sh
TOOL=icloud-ssh-agent ./scripts/sign.sh
TOOL=age-plugin-icloud ./scripts/sign.sh
```

This signs with your Apple Development identity and provisioning profile and writes `icloud-ssh-agent.app` or `age-plugin-icloud.app` in the repo root (both git-ignored). Rebuild after changes; it only takes a few seconds.

> **Heads up:** Dev builds are signed by the same team as releases, so they share the same iCloud Keychain access group and see your real synced keys across all Macs. Use throwaway names when experimenting.

## Testing `icloud-ssh-agent`

Run the dev agent in the foreground on a separate socket so your installed agent keeps serving `~/.ssh/icloud-ssh-agent.sock`:

```sh
alias dev="$PWD/icloud-ssh-agent.app/Contents/MacOS/icloud-ssh-agent"
dev serve --socket "$TMPDIR/icsa-dev.sock"
```

In a terminal, `serve` logs every decision to stderr (under launchd it logs to the unified log, viewable with `dev logs -f`). Ctrl-C stops it and removes the socket.

In another terminal (with the same `dev` alias):

```sh
export SSH_AUTH_SOCK="$TMPDIR/icsa-dev.sock"

dev list                                        # reads Keychain directly
ssh-add -l                                      # asks the dev agent
ssh -o IdentityAgent="$SSH_AUTH_SOCK" -v somehost
```

Commands that talk to the running agent need `--socket` when not using the default path:

```sh
dev unlock work --for 5m --socket "$SSH_AUTH_SOCK"
dev unlock work --for 5m --host github.com --socket "$SSH_AUTH_SOCK"
dev lock --socket "$SSH_AUTH_SOCK"
```

### Smoke-testing with throwaway keys

```sh
dev generate scratch                            # ssh-mldsa44-ed25519 (default)
dev generate scratch-p384 --type ecdsa-p384 --policy ssh=prompt,git=allow

# Git-style signing
dev public-key scratch-p384 > "$TMPDIR/scratch.pub"
echo hi | ssh-keygen -Y sign -n git -f "$TMPDIR/scratch.pub" > "$TMPDIR/hi.sig"

# Archive / unarchive
dev archive scratch-p384 && ssh-add -l && dev list
dev unarchive scratch-p384                      # prompts for Touch ID

# Clean up
dev delete scratch
dev delete scratch-p384
```

### Testing `ssh-mldsa44-ed25519` keys

macOS's built-in `ssh` and `ssh-add` (OpenSSH 10.5) silently ignore `ssh-mldsa44-ed25519` keys, so they won't appear in `ssh-add -l`. Use Homebrew's OpenSSH (`brew install openssh`) instead:

```sh
/opt/homebrew/bin/ssh-add -l
/opt/homebrew/bin/ssh -o IdentityAgent="$SSH_AUTH_SOCK" -o IdentitiesOnly=yes \
  -i <(dev public-key scratch) somehost         # server needs OpenSSH 10.6+ too
```

If Homebrew's `ssh` complains about Apple-only options like `UseKeychain`, add `IgnoreUnknown UseKeychain` at the top of `~/.ssh/config`.

### Gotchas

- **Reset `SSH_AUTH_SOCK` when you stop the dev agent.** Git and jj sign commits via `SSH_AUTH_SOCK`, so pointing at a dead socket breaks signing. Run `export SSH_AUTH_SOCK=~/.ssh/icloud-ssh-agent.sock` or open a new shell.
- **Don't run `dev install`.** It shares the Homebrew cask's launchd label and will overwrite its login item. If you want to dogfood the dev build on the default socket, run `icloud-ssh-agent uninstall`, run `dev serve` without `--socket`, and re-run `install` from the cask when done.
- **Older releases on other Macs** ignore the `archived` flag and skip key types they can't parse—hybrid keys syncing to an older Mac are harmless, while archived keys stay active there until that Mac upgrades.

## Testing `age-plugin-icloud`

`age` discovers plugins by name on `PATH`, so prepend the dev `.app`'s `Contents/MacOS` directory:

```sh
export PATH="$PWD/age-plugin-icloud.app/Contents/MacOS:$PATH"
which age-plugin-icloud                         # should point at the dev .app
```

Exercise it with a throwaway identity (post-quantum recipients need `age` 1.3.2+):

```sh
age-plugin-icloud --generate --name dev-scratch --access-control=everyTime > "$TMPDIR/dev-scratch.txt"
age-plugin-icloud --list --name dev-scratch

echo secret | age -e -i "$TMPDIR/dev-scratch.txt" -o "$TMPDIR/s.age"
age -d -i "$TMPDIR/dev-scratch.txt" "$TMPDIR/s.age"   # prompts for Touch ID

age-plugin-icloud --set-access-control --name dev-scratch --access-control=none
age -d -i "$TMPDIR/dev-scratch.txt" "$TMPDIR/s.age"   # no prompt

age-plugin-icloud --logs --last 10m
age-plugin-icloud --delete --name dev-scratch
```

`age -j icloud` also picks up the dev build while `PATH` is updated.

## Releases

See [Building from source](README.md#building-from-source) for signed, notarized release zips. Pushing a tag like `icloud-ssh-agent-v1.2.3` or `age-plugin-icloud-v1.2.3` (or publishing a release with that tag in GitHub) triggers the release workflow and updates the Homebrew cask.
