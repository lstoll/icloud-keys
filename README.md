# icloud-keys

Two macOS tools that keep private keys in iCloud Keychain so they sync across your Macs without copying key files around:

- [`age-plugin-icloud`](#age-plugin-icloud) — an [age](https://age-encryption.org) plugin for encrypting and decrypting files.
- [`icloud-ssh-agent`](#icloud-ssh-agent) — an SSH agent with per-key Touch ID policies (e.g. sign Git commits silently, prompt for SSH logins).

Each tool ships as a signed macOS app with its own Keychain access group, so other processes can't read its keys—and unless you explicitly export them, private keys never leave the app. Storage and sync work much like iCloud Passkeys (end-to-end encrypted software keys in iCloud Keychain, not hardware-bound to the Secure Enclave), except Touch ID policies are enforced by the app itself rather than macOS.

## Install

Requires an Apple silicon Mac running macOS 14+ with iCloud Keychain enabled.

```sh
brew tap lstoll/tap
brew trust --tap lstoll/tap
brew install --cask age-plugin-icloud
brew install --cask icloud-ssh-agent
```

Or grab the `.zip` from [Releases](https://github.com/lstoll/icloud-keys/releases), drop the `.app` in `/Applications`, and symlink the binary into your `PATH` (keep the binary inside the `.app` bundle so it retains Keychain access):

```sh
ln -s /Applications/age-plugin-icloud.app/Contents/MacOS/age-plugin-icloud /usr/local/bin/
ln -s /Applications/icloud-ssh-agent.app/Contents/MacOS/icloud-ssh-agent /usr/local/bin/
```

## age-plugin-icloud

Generate an identity once (defaults to name `default`, access control `5m`):

```sh
mkdir -p ~/.age
age-plugin-icloud --generate > ~/.age/icloud.txt
```

`~/.age/icloud.txt` only holds a pointer to the Keychain item plus the public `age1pq1...` recipient in a comment — the ML-KEM-768/X25519 private key stays in iCloud Keychain. On another Mac, recreate the file with:

```sh
mkdir -p ~/.age
age-plugin-icloud --list --name default > ~/.age/icloud.txt
```

Encrypt and decrypt with `age` (1.3.2+ for post-quantum recipients):

```sh
age -e -i ~/.age/icloud.txt -o secret.age file
age -d -i ~/.age/icloud.txt -o file.decrypted secret.age
```

You can also pass `-j icloud` instead of `-i ~/.age/icloud.txt` to encrypt to `default` and try all stored identities when decrypting. Anyone with the `age1pq1...` public recipient can encrypt to you without the plugin (`age -r age1pq1...`).

### Access control

Set `--access-control` when generating (e.g. `age-plugin-icloud --generate --name work --access-control=everyTime`) or update it later:

| Mode | Behavior |
| --- | --- |
| `none` | No prompt |
| `everyTime` | Prompt for Touch ID / password on every decrypt |
| `5m` | Prompt, then reuse approval for 5 minutes on this Mac (a recent Touch ID unlock also counts) |

### Managing identities

```sh
age-plugin-icloud --list
age-plugin-icloud --set-access-control --name work --access-control=everyTime
(umask 077; age-plugin-icloud --export --name work > work.key)
age-plugin-icloud --delete --name work
age-plugin-icloud --logs            # --follow, --last 2h
```

`--set-access-control` and `--export` always prompt for Touch ID. `--delete` removes the key from iCloud Keychain across all your devices. All decrypts, exports, and policy changes are written to the macOS unified log.

## icloud-ssh-agent

### Setup

Register the agent as a login item, generate a key, and grab its public half:

```sh
icloud-ssh-agent install
icloud-ssh-agent generate work
icloud-ssh-agent public-key work
```

If macOS asks for approval, allow it in **System Settings → General → Login Items**. Then point SSH at the agent in `~/.ssh/config`:

```sshconfig
Host *
  IdentityAgent ~/.ssh/icloud-ssh-agent.sock
```

For Git commit signing, export `SSH_AUTH_SOCK` in your shell profile and point Git at the `.pub` file:

```sh
export SSH_AUTH_SOCK="$HOME/.ssh/icloud-ssh-agent.sock"

icloud-ssh-agent public-key work > ~/.ssh/work.pub
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/work.pub
git config --global commit.gpgsign true
```

You can use the same `.pub` file to pin a key to a host in `~/.ssh/config`:

```sshconfig
Host github.com
  IdentityFile ~/.ssh/work.pub
  IdentitiesOnly yes
```

### Key types

`generate` creates a post-quantum `ssh-mldsa44-ed25519` key by default. This requires **OpenSSH 10.6+ on both ends** — the `ssh` bundled with macOS (10.5) doesn't support it yet, so you'll need e.g. `brew install openssh`. For hosts that don't support ML-DSA yet, pass `--type ecdsa-p384`.

You can also import existing OpenSSH or PEM keys (Ed25519, ECDSA, RSA, or `ssh-mldsa44-ed25519`):

```sh
icloud-ssh-agent import legacy ~/.ssh/id_ed25519
```

Pass `-` as the path to read from stdin.

### Policies and temporary unlocks

Each key has a policy mapping a purpose to an action:

| Purpose | Covers | Default |
| --- | --- | --- |
| `ssh` | SSH logins | `prompt` |
| `git` | Git commit/tag signing (`git` namespace) | `allow` |
| `sign` | Other `ssh-keygen -Y sign` namespaces | `prompt` |

Actions are `allow`, `prompt`, `prompt-5m` (5-minute reuse per key and purpose), and `deny`. Unlisted purposes and unclassifiable requests are denied. Forwarded agent connections always prompt.

Change a policy with `set-policy` (always prompts for Touch ID):

```sh
icloud-ssh-agent set-policy work git=allow,ssh=prompt-5m
```

If you're doing a burst of SSH work and want to skip prompts for a while, unlock a key on this Mac (default 10m, max 8h):

```sh
icloud-ssh-agent unlock work --for 30m
icloud-ssh-agent unlock work --for 30m --host github.com
icloud-ssh-agent lock work          # or `lock` for all keys
```

`--host` (repeatable, accepts `host` or `host:port`) limits the unlock to SSH logins to hosts already in your `known_hosts`, matching by host key rather than hostname. `deny` rules and forwarded connections still apply, and unlocks clear if the agent restarts.

### Managing keys and logs

```sh
icloud-ssh-agent list
icloud-ssh-agent archive work       # stop offering/signing everywhere, keep in Keychain
icloud-ssh-agent unarchive work     # prompts for Touch ID
(umask 077; icloud-ssh-agent export work > work.pem)
icloud-ssh-agent delete work        # removes from iCloud Keychain on all devices
icloud-ssh-agent status
icloud-ssh-agent logs               # -f to follow, --last 2h
icloud-ssh-agent uninstall          # removes login item, keeps keys
```

## Building from source

Requires Xcode (or Command Line Tools) and a provisioning profile for `li.lds.age-plugin-icloud` or `li.lds.icloud-ssh-agent`:

```sh
TOOL=age-plugin-icloud ./scripts/sign.sh
TOOL=icloud-ssh-agent ./scripts/sign.sh
```

For signed, notarized release zips, run `./scripts/dist.sh` with Developer ID and notarization credentials configured.

To run and test local builds of either tool next to an installed release, see [DEVELOPMENT.md](DEVELOPMENT.md).
