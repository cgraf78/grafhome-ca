# Grafhome CA

[![Tests](https://github.com/cgraf78/grafhome-ca/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/cgraf78/grafhome-ca/actions/workflows/test.yml?query=branch%3Amain)
[![Latest release](https://img.shields.io/github/release-date/cgraf78/grafhome-ca?display_date=published_at&label=latest%20release)](https://github.com/cgraf78/grafhome-ca/releases/latest)
[![License](https://img.shields.io/badge/license-MIT-67ac09)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-%3E%3D1.88-blue)](Cargo.toml)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20WSL%20%7C%20Termux-lightgrey)](#installation)

Auto-renewing SSH certificates for a small fleet, without hand-managed
`authorized_keys` or `known_hosts`. `grafhome-ca` drives a
[Smallstep](https://smallstep.com) `step-ca` from typed TOML policy. Hosts and
users enroll through a copy-paste request and grant exchange, certificates
renew unattended on macOS, Linux, and Android/Termux from an hourly cron or
timer job you install, and revocation is enforced on every managed server
through OpenSSH key revocation lists.

**Status:** this is the author's home-lab CA tooling, published as a working
reference. The code contains no site data: real policy lives in your own config
directory, and `examples/site-config` is a complete sanitized example. It is
not a general product. There is no stability promise, first-time CA setup
isn't documented step by step, and upgrades can require the migration steps
described in this README.

## How it works

Smallstep owns the cryptography: `step-ca` runs the CA server, and
`grafhome-ca` invokes `step` internally, so users and operators never run
`step` commands themselves. `grafhome-ca` owns the policy, enrollment, and
certificate lifecycle:

1. Write site policy under `${XDG_CONFIG_HOME:-~/.config}/grafhome-ca`, kept in
   a private repo or configuration system, and validate it with
   `grafhome-ca check`.
2. `grafhome-ca render` writes non-secret deployment files (Smallstep,
   OpenSSH, systemd) into a staging directory you choose, for review and
   deployment.
3. A host or user runs `grafhome-ca ssh enroll`, and an operator on the CA origin
   runs `grafhome-ca ssh approve`; the two exchange one pasted request and grant.
4. Scheduled `grafhome-ca ssh renew` and `grafhome-ca ssh apply` jobs keep
   certificates, trust files, and revocation lists current.

The SSH commands live under `grafhome-ca ssh`. The older top-level spellings
(`enroll`, `approve`, `renew`, `revoke`, `enrollment`, `status`, and
`apply host`) have been removed; update any script or cron entry that still
uses them to the `ssh` form, for example `grafhome-ca ssh renew host`.

Only explicit commands change live state: enrollment, approval, renewal,
revocation, apply, and the one-time migrations. Distributing private site config is left to your
own configuration management. The `examples/site-config` tree uses reserved
example names and addresses, so tests validate a complete config without any
real site data.

## Layout

- `examples/site-config/`: sanitized example tree mirroring
  `${XDG_CONFIG_HOME:-~/.config}/grafhome-ca`.
- `schemas/`: JSON Schemas for checked-in config, policy, and public exports.
- `templates/`: non-secret SSH, systemd, and Smallstep templates.
- `src/`: Rust core APIs and CLIs.
- `scripts/`: release helpers using generated commit-timestamp versions.

## Installation

Install the latest published CLI and its complete public runtime payload
without a Rust toolchain:

```sh
git clone https://github.com/cgraf78/grafhome-ca.git
cd grafhome-ca
./install.sh
```

The installer verifies the release archive against its published SHA-256 file,
keeps the complete release under `${XDG_DATA_HOME:-~/.local/share}/cgraf78`,
and activates `grafhome-ca` under `~/.local/bin`. It installs no site policy,
enrollment state, keys, certificates, or host configuration. Re-running it is
an idempotent update. Use `--version <tag>` to pin a release.
Use `--archive <path>` with `--checksum <path>` for a previously downloaded
archive. Run `./install.sh --help` for destination overrides. A checksum
detects corruption and wrong assets; it is not a signed provenance mechanism.
For online installs, when GitHub CLI 2.49+ is logged in to github.com, the
installer also verifies the archive's GitHub artifact attestation (signed by
`cgraf78/actions`) and refuses an archive without a valid one. Otherwise it
proceeds on the checksum alone and says so. `--require-attestation` makes
verification mandatory: the installer fails before downloading unless GitHub
CLI 2.49+ is logged in to github.com. `--archive` installs are checksum-only,
and combining `--archive` with `--require-attestation` is an error.
For manual verification and troubleshooting, see the
[shared attestation verification guide](https://github.com/cgraf78/actions/blob/main/docs/workflow-api.md#verifying-published-attestations).
It explains how to constrain the source repository and the separate shared
signer workflow pinned by the release.

## Quick start

From the clone, validate and preview the bundled example site with the
installed binary. Neither command contacts a CA or writes files:

```sh
grafhome-ca check --config-root examples/site-config
grafhome-ca render --dry-run --config-root examples/site-config
```

`check` prints `ok: config and policy valid; ...` with the example CA URLs, and
`render --dry-run` lists every deployment file it would write, with its mode.
Copy `examples/site-config` to `${XDG_CONFIG_HOME:-~/.config}/grafhome-ca` as
the starting point for your own policy.

## Commands

### Offline policy queries

`grafhome-ca policy user-enrollment` reads local policy and emits a JSON object
with `user`, `host`, and a boolean `enabled`. It uses the same identity defaults
as enrollment (`GRAFHOME_CA_LOCAL_USER` / `GRAFHOME_CA_LOCAL_HOST`, then the
local account and hostname). Pass `--user`, `--host`, or `--config-root` to
query a different identity or policy tree.

An active enrollment relationship enables the check; destination login
permissions do not. Both enabled and disabled decisions exit successfully.
Invalid or missing policy exits unsuccessfully without a decision. The query
does not contact the CA, invoke Smallstep, or read local enrollment credentials
and certificates, making it suitable for offline health checks.

`grafhome-ca policy host-certificate` emits `host`, a boolean `enabled` that is
true when policy gives the host the SSH server role, and `certificate`, the
host certificate path derived from `GRAFHOME_CA_HOST_KEY_PATH` (under
`$PREFIX` on Termux). It uses the host enrollment default
(`GRAFHOME_CA_LOCAL_HOST`, then the hostname) and accepts `--host` and
`--config-root`. Because clients trust SSH servers only through the host CA,
a server whose certificate lapses becomes unreachable; a monitor can use this
query to find and read the public certificate without root or the CA. Exit
behavior matches `user-enrollment`.

Validate site policy and config from the default XDG location:

```sh
grafhome-ca check
```

Validate the checked-in example config:

```sh
grafhome-ca check --config-root examples/site-config
```

Render reviewed deployment files into a staging directory:

```sh
grafhome-ca render --out-dir /tmp/grafhome-ca-render
```

Use `--clean` for rollout staging directories so removed or renamed generated
files cannot linger from a previous render. It removes generated top-level
roots, such as `hosts/`, while preserving unrelated files in the output
directory:

```sh
grafhome-ca render --clean --out-dir /tmp/grafhome-ca-render
```

Preview rendered files without writing:

```sh
grafhome-ca render --dry-run
```

After CA state has been initialized, export public trust material for private
rollout:

```sh
grafhome-ca export --out-dir /tmp/grafhome-ca-public
```

The export bundle contains no secrets: `root_ca.crt`, `root_fingerprint`,
`ssh_host_ca_key.pub`, `ssh_user_ca_key.pub`, `user_ca_keys.pem`,
`ssh_known_hosts`, and `manifest.json`. It may contain private topology in the
CA URL and host certificate principals, so do not commit real export bundles to
this public repo.

Print a local validation-only JSON fixture with JWK placeholders replaced by
deterministic public test provisioners and live CA state paths rewritten to
unusable fixture paths:

```sh
grafhome-ca materialize-test-ca-fixture > /tmp/grafhome-ca-fixture.json
```

Enrollment provisioner private JWKs live only on the CA origin under
`${GRAFHOME_CA_STATE_DIR}/secrets/provisioners`. The corresponding provisioner
objects in `ca.json` contain public verification keys, issuance claims, and
templates, but no `encryptedKey` for the public provisioner API to return.

For an existing CA, upgrade the binary on the CA origin and every enrolled
client before distributing policy that contains the new `renewal_*`,
`allow_effectively_infinite_cert`, `require_ssh_admin_access`, or `ssh_admin`
fields. Old policy remains readable by the new binary, so this binary-first
sequence does not require a flag day. Then run the one-time migration before
installing a newly rendered `ca.json`:

```sh
grafhome-ca migrate enrollment-provisioner-keys
```

The migration preserves each enrollment provisioner's public key, re-encrypts
its private JWK with a fresh independent password, and writes canonical
`.pub.json`, `.priv.json`, and `.password` files. It does not edit `ca.json`, so
existing enrollment tokens remain verifiable until the reviewed config rollout.
It is safe to rerun after completion.

Materialization carries every live device-bound renewal provisioner into the
newly rendered config, preserving its public key and issuance templates while
applying the finite renewal claims. Existing enrolled hosts and users therefore
keep their provisioner names, keys, and renewal credentials. It fails closed
unless both enrollment provisioners have complete encrypted key/password files
whose public material matches the live CA, so a skipped or partial migration
cannot silently disable later approvals.

The first rollout of SSH key-bound enrollment templates intentionally
invalidates any still-unconsumed grant minted by an older binary: that token
does not contain the bound public-key claim. Finish or discard outstanding
short-lived grants before `apply ca`. After rollout, rebuild the request with
`ssh enroll host --restart --request-only` or
`ssh enroll user --restart --request-only` and approve it again with the upgraded
CA origin. If the earlier approval already created a live renewal provisioner
that is absent from the registry, export and import its public enrollment
material first, then re-approve the rebuilt request. Do not weaken the
public-key guard to accept a legacy token.

Treat materialization and installation as one CA maintenance window. The
command takes the same CA lock as approval, revocation, and policy application
while it snapshots live state, but a staged output cannot remain current after
that lock is released. Pause those mutation commands until the materialized
file is installed and the CA is healthy; if live `ca.json` changes meanwhile,
discard the staged output and materialize it again. This prevents an old
snapshot from restoring a revoked renewal provisioner or omitting a newly
approved one.

Materialize reviewed runtime JWK provisioners into the staged `ca.json` after
the migration (or after new bootstrap keys have been generated in the same
private directory):

```sh
grafhome-ca materialize \
  --live-ca-json /srv/example-ca/step/config/ca.json \
  --staged-ca-json /tmp/grafhome-ca-render/hosts/ca-host/srv/example-ca/step/config/ca.json \
  --jwk-dir /srv/example-ca/secrets/provisioners \
  --out-file /tmp/grafhome-ca-render/hosts/ca-host/srv/example-ca/step/config/ca.json
```

Host enrollment uses the same request-and-approval shape as user enrollment:

Before enrollment, install `grafhome-ca` and the Smallstep CLI. Grafhome uses
the standard `step` executable on desktop platforms; Android builds prefer
`step-cli`, the unambiguous name used by Termux's official package. Provision
the private site config under
`${XDG_CONFIG_HOME:-~/.config}/grafhome-ca`. The CA origin additionally needs
the `step-ca` server package. No client CA fingerprint file or previous
Smallstep client state is required: the approved grant carries the CA URL and
root fingerprint, and `grafhome-ca` creates and verifies pinned trust in its
dedicated Smallstep state directory.

On macOS, install `step` with Homebrew as the normal administrator account.
Before root-run host enrollment, install a root-owned copy in the standard
system path; do not run Homebrew as root:

```sh
sudo install -d -o root -g wheel -m 0755 /usr/local/bin
sudo install -o root -g wheel -m 0755 "$(command -v step)" /usr/local/bin/step
```

Privileged operations use the configured `GRAFHOME_CA_ROOT_STEP_BIN` when it is
available, then trusted standard system locations and `PATH`. A root process
rejects a `step` binary, or any directory containing it, when it is owned by
another user or writable by one, except for root-owned sticky directories such
as `/tmp`. This prevents host enrollment from executing a user-controlled
binary.

```sh
# Target host as root. Leave this running after copying its REQUEST line.
grafhome-ca ssh enroll host

# CA origin as root. Paste the REQUEST, press Enter, approve it, and copy GRANT.
grafhome-ca ssh approve host
```

The target generates its device-bound renewal JWK locally; only its public half
leaves the host. After the grant is pasted back, `ssh enroll host` installs the SSH
host certificate and trust configuration, proves JWK renewal works, validates
`sshd`, and reloads it. Scheduled renewal runs `grafhome-ca ssh renew host`; site
policy retains each host's configured renewal owner.

On Termux, run host lifecycle commands as the Termux app owner rather than
through `sudo`. When `TERMUX_VERSION`, `HOME`, and `PREFIX` identify a protected
Termux installation, `grafhome-ca` keeps host Step state under
`$HOME/.config/grafhome/host-step`, uses `$PREFIX/bin/step-cli`, and installs
OpenSSH policy and the host certificate under `$PREFIX/etc/ssh`. The app
owner's explicit principals file lives under `$HOME/.ssh/grafhome` and is
protected by Grafhome's recursive ownership, mode, and symlink checks plus
Android's app sandbox. The Termux-only fragment disables `StrictModes` because
Android's system-owned app-data ancestors cannot satisfy its POSIX checks;
it also disables static `authorized_keys`, making Termux public-key login
CA-only. System OpenSSH hosts retain their existing behavior. Grafhome reloads an enabled
`termux-services` job with `sv hup sshd`. Install `termux-services` and run
`sv-enable sshd` before enrollment. Because Termux maps SSH logins onto one
Android app account, the generated server policy uses one explicit app-owner
principals file containing the principals authorized by site policy; it does
not depend on Android's device-specific account name.

After changing and distributing site policy, preview and activate the affected
host's OpenSSH policy locally:

```sh
# Affected system host as root, or Termux host as its app owner.
grafhome-ca ssh apply --dry-run
grafhome-ca ssh apply
# When OS inference is unsuitable, select the local policy identity explicitly.
grafhome-ca ssh apply --host policy-host
```

`ssh apply` uses the same validated site model and pinned CA trust as
enrollment. It reconciles only Grafhome-managed OpenSSH files for the local
host, including the dedicated authorized-principals directory and role-scoped
key revocation lists (KRLs). Servers receive revoked user keys through
`RevokedKeys`; clients receive revoked host keys through `RevokedHostKeys`.
The command compiles and verifies binary KRLs, validates `sshd -t` and
`ssh -G` as applicable, then reloads SSH. A no-op does not reload SSH. If
validation or reload fails, the command restores the previous files and
reloads that configuration.
`--host` selects the policy identity applied to this machine and overrides
`GRAFHOME_CA_LOCAL_HOST`; it is not a remote destination.
Removing an authorization row therefore removes its stale principals file on
the affected host. This changes login authorization; it does not revoke an
enrollment or an already-issued certificate, which remains the responsibility
of `ssh revoke host` or `ssh revoke user`.

For unattended convergence after a private policy update, run the same command
with scheduled-mode guards:

```sh
grafhome-ca ssh apply --if-enrolled --quiet
```

An unenrolled host is skipped without output. Routine success and no-op output
are also suppressed, while invalid policy,
unsafe filesystem provenance, `sshd` validation failures, and rollback errors
remain fatal and visible. Sites can enable `require_ssh_admin_access = true`
and mark one or more active users with `ssh_admin = true`; policy validation
then requires every SSH server to retain an active login mapping for at least
one such user.

After changing CA issuance policy, reconcile the live CA policy on the CA
origin:

```sh
# CA origin as root. Dry-run lists changed authority and provisioner policy.
grafhome-ca apply ca --dry-run
grafhome-ca apply ca
```

`apply ca` updates Grafhome-owned authority allow-lists, duration claims, and
SSH-CA claims. Adding or removing a policy principal therefore updates the live
CA without redeploying its initial configuration. The command preserves
unmanaged authority policy fields, provisioner keys, unknown claims,
renewal-provisioner restrictions, and operator-owned provisioners. It also
enforces the enrollment provisioners' X.509-deny and fixed SSH user/host
templates. A change is installed with the same backup, restart, health-check,
and rollback path used by enrollment; a no-op does not restart the CA.

`apply ca` is also where issuance authority is narrowed. It refuses to run
while any JWK provisioner other than an enrolled X.509 one lacks the X.509 deny
template, removes every ACME provisioner, and removes X.509 provisioners whose
key is tombstoned. A live X.509 provisioner with
no active policy declaration stops the command until the declaration is restored
or the enrollment is revoked. That refusal stops the command, not the provisioner,
which keeps issuing until it is revoked.

### X.509 enrollment

`tlshd` accepts any unexpired certificate chaining to the root, so who can
obtain a certificate is the entire control. Each `[x509_certs.<name>]`
declaration therefore gets its own JWK provisioner, whose template pins the subject, names, key usage, single
extended key usage, and enrolled public key. Smallstep's own `/renew` and `/rekey`
are disabled on it, so `x509 renew` always goes through the JWK, and it cannot
issue SSH certificates.

```sh
# Target host as root, after `grafhome-ca ssh enroll host`.
grafhome-ca x509 enroll nfs-client

# CA origin as root. Paste the REQUEST line, or pass --request-file.
# Run `grafhome-ca apply ca` as well when the declared names are new to the
# authority allow-list; approval does not change it, and issuance is refused
# until it runs.
grafhome-ca x509 approve

# Target host as root. See "X.509 renewal and status".
grafhome-ca x509 renew nfs-client

# CA origin as root.
grafhome-ca x509 revoke --host edge-host --reason "device retired" nfs-client
```

Enrollment creates a P-256 certificate key and a renewal JWK on the host, each
private part `0600`, and prints one public `REQUEST:` line. Rerunning it reprints
the same request. Approval validates that request against policy, restarts
`step-ca`, and rolls back on failed health while keeping the registry record
`Pending`, so a retry resumes the same enrollment.

Revocation removes the provisioner and records a `[[x509_keys]]` tombstone, so
the same key cannot enroll again. Certificates already issued stay valid until
they expire. To replace a revoked key, distribute the updated
`policy/revocations.toml` to the host and rerun `x509 enroll`, which replaces
only tombstoned material.

### X.509 renewal and status

```sh
# Cron, as root. Renewal retries every 5 minutes; status alerts by mail on output.
grafhome-ca x509 renew --if-enrolled --if-reachable --quiet
grafhome-ca x509 status --if-enrolled --quiet

# Boot unit, before anything needs the certificate.
until grafhome-ca x509 renew nfs-client --if-enrolled --if-reachable; do sleep 15; done
```

`x509 renew` issues a missing certificate and renews once a third of its lifetime
has passed, which is 16h remaining for a 24h certificate and 480h for a 720h one.
With no name it covers every active certificate on the host. It re-signs the
existing private key with a token from the renewal JWK, on the certificate's own
`ca_endpoint`, so an expired certificate renews normally. The result is checked
against the declared names, usage, and key and against the pinned root alone, then
renamed over `cert.pem`, which holds the leaf and intermediate. A failure at any
point leaves the live files untouched.

A key staged by re-enrollment forces the next renewal. Signing finishes before
either rename, then the key moves and the certificate follows. A handshake or crash
between the two renames fails, and the next run repairs the pair.

`--if-enrolled` skips a certificate only when the host holds no material for it at
all. A host that kept `cert.pem` but lost its JWK or root is enrolled and broken: from
the renewal point it reports the problem on every run, even under `--quiet`, and it
fails once the certificate stops working. `--if-reachable` decides by what the host
still has:

| Live certificate | CA unreachable, or renewal fails | Output |
| --- | --- | --- |
| Works | Exit 0 | Silent under `--quiet` |
| Missing, expired, unreadable, or not matching its key | Exit nonzero | Silent under `--quiet` |

A TCP probe cannot see past a proxy, so a failed token or signature counts as
unreachable. A candidate the host refuses is reported even under `--quiet`, because
an outage cannot explain it. Lock contention follows the same split: a run skips
while the live certificate works and waits otherwise. Each `step` call has a 60s
limit and each lock wait a 120s limit.

`after_renew` runs only after a new certificate is published. Its program must pass
the same ownership checks as `step`. A failure exits nonzero under every flag, and
the certificate stays published. The hook is not retried; the next renewal runs it
again.

`x509 status` never contacts the CA, so it still reports during an outage. It prints
and exits nonzero for a missing, unreadable, expired, or mismatched certificate, one
missing its intermediate, or one with under a third of its lifetime left: 8h for a
24h certificate and 240h for a 720h one. `--quiet` hides only healthy output.

User enrollment requires one public request copied to the CA and one secret
grant copied back. User and host default to `GRAFHOME_CA_LOCAL_USER` and
`GRAFHOME_CA_LOCAL_HOST` when set, then to the current account and short
hostname, so normal enrollment needs no identity flags. The environment
variables describe local policy identities, not a remote SSH destination or
login account, and explicit `--user` and `--host` flags take precedence:

```sh
# Client host. Enter the renewal password once and leave this running.
# Copy its REQUEST line to the CA, then paste the returned GRANT here.
grafhome-ca ssh enroll user

# CA origin as root. Paste the REQUEST line, press Enter, and approve it.
grafhome-ca ssh approve user

# Rare allowlisted case: issue the initial certificate for roughly 292 years.
# Upgrade grafhome-ca on the target client before approving this grant.
grafhome-ca ssh approve user --effectively-infinite

# Normal use after enrollment.
ssh ca-host
```

If the standard `~/.ssh/id_ed25519` identity already exists, enrollment offers
to use it (the default), replace it, or cancel. Reuse verifies that the public
key matches the private key before creating the Grafhome renewal credential.

Scheduled renewal should run
`grafhome-ca ssh renew host --if-enrolled --if-reachable --quiet` as root on a
system OpenSSH host or as the app owner on Termux, and
`grafhome-ca ssh renew user --if-enrolled --if-reachable --quiet` as the enrolled
user. Both commands infer the local identity, skip fresh certificates without
contacting the CA, and return successfully without output when enrollment or
local renewal material is absent. `--if-reachable` also skips while the DNS name
renewal connects to does not resolve or none of its addresses accepts a short
TCP connection. The probe never uses the endpoint's policy `address`, so a
client away from the site network follows the same name as renewal.
Configuration errors always remain visible. Once the certificate is due, trust
and renewal errors do as well, and so do unexpected local socket errors unless
another resolved address reported an outage. An advisory per-scope lock prevents
overlapping renewal runs. A new certificate is signed apart and then renamed
into place, so a failed run leaves the old one. When `sshd` cannot be validated
or reloaded after a host renewal, every later run tries again and reports the
failure, because a running server may still present the old certificate.
`grafhome-ca` installs no schedule;
run these hourly from cron or a systemd timer. User enrollment
stores the password in macOS Keychain on macOS. On Linux it uses an encrypted
systemd credential and also stores the password in Secret Service when
available. It first attempts a user-scoped credential, supported by systemd 256
and newer. If that is unavailable, `grafhome-ca` falls back to encryption bound
to the machine's TPM without fixed PCR binding, so routine firmware and Secure
Boot database updates do not strand the credential. The user must be able to
open the TPM resource manager; on distributions that restrict `/dev/tpmrm0` to
the `tss` group, add the enrolled user to that group and start a new login
session before enrollment. The
credential file remains owner-only, and copied home-directory data cannot be
decrypted away from the original TPM. `grafhome-ca` tries both formats while
reading, so upgrading systemd does not require reenrollment. It never silently
falls back to a plaintext Linux password file.

On Android/Termux it uses an owner-only file within Termux's app-private data
directory, which Android isolates from other apps and Termux excludes from
Android backup. This Android credential is not separately
application-encrypted; processes already running as the Termux app user can
read it, just as they can use the unencrypted OpenSSH identity stored beside
it. `ssh renew user` reads the corresponding platform store for unattended renewal.
Other deployments must provide equivalent scheduling.

`ssh enroll user` generates or reuses the SSH identity at OpenSSH's standard
`$HOME/.ssh/id_ed25519` paths, generates or reuses the renewal key (validating
the password against an existing key), stores the renewal password unless it
is already stored or supplied with `--password-file`, prints the public
request, and waits for the grant. After the grant is pasted, the same process
bootstraps pinned CA trust, obtains the initial certificate, stores it beside
the identity, verifies renewal, and removes pending state. If any default
identity file already exists, enrollment lists the conflicting paths and
offers the choice described above. When `id_ed25519` or `id_ed25519.pub` is
missing or not a regular file, only replace or cancel (the default) is
offered. Replace removes the complete key and certificate set;
cancel leaves every file unchanged. A terminated process can resume from
pending state by running `ssh enroll user` again. If the pending request is lost
or damaged, run
`ssh enroll user --restart` to rebuild and print it from the existing SSH and
renewal public keys. Host enrollment supports the equivalent root-run
`grafhome-ca ssh enroll host --restart`. Restarting does not replace private keys;
run ordinary enrollment from a fresh state when new keys are required.

File overrides exist for automation:
`--request-file`, `--grant-file`, and `--password-file`; `--request-only` emits
the request without waiting. `ssh approve user --yes` skips operator confirmation.
Pasted requests and grants may include or omit their `REQUEST:` or `GRANT:`
label, and surrounding whitespace is ignored. At an interactive prompt, paste
the REQUEST or GRANT document and press Enter; `Ctrl-D` is not required.
Interactive input bypasses the terminal's canonical line-size limit, so long
single-line grants paste completely on macOS and Linux.
Redirected stdin and file inputs retain read-to-EOF behavior for automation and
formatted multiline documents, and may include copied terminal output around a
labeled document.

Routine user renewal is always bounded by the enrollment provisioner's
`renewal_default_ttl` and `renewal_max_ttl`. An effectively-infinite initial
certificate requires both the explicit `--effectively-infinite` flag and
`allow_effectively_infinite_cert = true` on the exact active user/client-host
policy row. Ordinary `--cert-ttl` values cannot exceed `renewal_max_ttl`.
This exceptional grant uses enrollment document version 2 so an older client
fails safely before issuance instead of replacing the approved certificate
with a routine renewal. The upgraded client preserves the initial certificate
and proves renewal works by writing a temporary certificate. Routine grants
remain version 1 and retain their existing wire format.

An effectively-infinite certificate is a long-lived bearer credential. Use a
hardware-backed or otherwise non-exportable SSH key where the device supports
one. `ssh revoke user` records the underlying public key for `RevokedKeys`, but
invalidation begins on each server only after the updated private policy has
been distributed and `grafhome-ca ssh apply` has completed there.

Active revocation does not require a certificate serial:

```sh
# Disable the host identity and every user enrollment on that host.
grafhome-ca ssh revoke host --host ca-host

# Disable every enrolled client host for a user, or only one client host.
grafhome-ca ssh revoke user --user alice
grafhome-ca ssh revoke user --user alice --host laptop-a
# Store an optional audit reason with newly recorded keys.
grafhome-ca ssh revoke host --host ca-host --reason "device retired"
```

The canonical policy must contain a dedicated tracked file before the first
revocation. Keep the file in private site configuration because its host and
user metadata may describe private inventory:

```toml
# policy/revocations.toml
format_version = 1
```

Successful approvals automatically record the SSH public key and the public
device-renewal JWK in
`${GRAFHOME_CA_STATE_DIR}/enrollments/registry.json` on the CA origin. This
owner-only file is mutable CA state, not tracked policy; include it in origin
backups. Routine host and user renewal neither reads nor updates the registry,
so registry maintenance cannot interrupt already-enrolled clients.

Backfill enrollments that predate the registry by exporting existing public
material on each target and importing it on the CA origin. Export does not
rotate keys or write enrollment state. Import verifies the exported renewal
JWK against the live provisioner, binds that provisioner's SSH template to the
exported SSH key, and restarts and health-checks step-ca before activating the
registry record. Explicit identities remain exportable and importable after
their policy rows have been disabled or removed:

```sh
# System host as root, or a Termux host as its app owner.
grafhome-ca ssh enrollment export host --host policy-host > host-enrollment.txt

# User account on its enrolled client host.
grafhome-ca ssh enrollment export user \
  --user policy-user --host policy-host > user-enrollment.txt

# CA origin as root.
grafhome-ca ssh enrollment import --request-file host-enrollment.txt
grafhome-ca ssh enrollment import --request-file user-enrollment.txt
```

Import is a trusted migration assertion for legacy provisioners. Verify the
exported SSH fingerprint against the target's current certificate or another
trusted inventory before importing it. The binding prevents future issuance
for a different key, but CA state cannot discover a different key that a legacy
unbound provisioner may have signed historically.

Revocation fails closed if any matching live provisioner is absent from the
registry or has a different renewal key. `ssh revoke host` selects the host key and
all user keys enrolled on that client host; `ssh revoke user` selects the requested
user scope. The tracked file stores canonical plain public keys, SSH
fingerprints, renewal JWK fingerprints, UTC timestamps, and optional reasons.
Tracking both fingerprints preserves the no-key-reuse rule even if the
untracked registry must be restored from backup. Logical host and user names
may be reused after revocation only with both a new SSH key and a new renewal
key. Previously revoked keys remain permanent tombstones.

The command writes the tracked key entries before changing live CA state. If CA
activation fails, the conservative policy entries remain staged and rerunning
the same command is safe. After success, commit and distribute the policy, then
run `grafhome-ca ssh apply` on managed SSH hosts. A KRL entry for a plain key
rejects the current certificate and later renewed certificates for that same
key. Host apply updates files atomically and restores the previous validated SSH
configuration if validation or reload fails.

Initial enrollment tokens and every device renewal provisioner are constrained
to the approved SSH public key. Possession of a renewal JWK therefore cannot be
used to obtain a certificate for a replacement key that is absent from the
registry and KRL ledger.

Inspect live enrollment state from the CA or an enrolled client. The command
queries the CA's public provisioner API through the locally pinned trust root;
it does not read `ca.json` directly:

```sh
grafhome-ca ssh status --host ca-host
grafhome-ca ssh status --user alice
grafhome-ca ssh status --user alice --host laptop-a
```

Add `--quiet` to suppress output and use the exit status as a predicate. It
succeeds only when the requested host or user-client enrollment is active. Add
`--renewable` to also require the local trust and credential material needed by
a scheduled renewal.

The root-run revoke commands remove the renewal JWK provisioner and immediately
stop future issuance and renewal. OpenSSH does not query step-ca on each login,
so an already-issued certificate remains usable only until its key reaches the
relevant server or client KRL (or until the certificate expires). The default
policy lifetimes remain 24 hours for users and 168 hours for hosts.

Enrollment grants are read from stdin so their Smallstep tokens do not appear
in shell history. The public request contains no token, password, or private
key. Smallstep accepts signing tokens only as command arguments, so executor
errors redact token values but process listings can briefly show the child
`step` command while certificate signing is running.

Before `apply`, `approve`, or `revoke` reads policy or performs side effects,
it verifies the filesystem provenance of every config and policy input. Every
lexical path component, symlink, resolved target component, and input file must
be owned by root or the invoking account and must not permit group or world
writes. Root-owned sticky directories such as `/tmp` retain their normal Unix
exception. This accepts protected symlinks from a configuration manager while
preventing another local account from substituting policy for a privileged
invocation. On the
documented root-run workflows, the invoking account is root, so the complete
input chain must be root-owned.

System host lifecycle commands (`ssh enroll host`, `ssh renew host`, `ssh apply`, and
host enrollment export) and CA state commands (`materialize`,
`migrate enrollment-provisioner-keys`, `apply ca`, `ssh approve host`,
`ssh approve user`, `ssh revoke host`, `ssh revoke user`, and `ssh enrollment import`) enforce
an effective UID of root. CA state commands additionally compare the kernel
hostname with the configured `ca_origin` target. A configured FQDN requires an
exact match; a configured short name also matches that kernel name's short
component. Policy identity environment overrides cannot spoof this check.
Termux host lifecycle commands
instead accept the unprivileged app owner after verifying that `HOME` and
`PREFIX` are absolute, owner-controlled directories without group or other
write access; all host state and OpenSSH targets are then derived beneath those
roots. Other non-root or off-origin invocations fail before reading enrollment
input or changing state. The test suite may also exercise system paths without
root only when configuration, CA state, keys, helper tools, and redirected
installation targets are confined beneath one protected temporary sandbox.

This release replaces the old direct `user-login` and shared SSHPOP renewal
flows. Site policy should use
the `user_enrollment` provisioner role and point users at that provisioner name;
the examples use `grafhome-user-enrollment`.

## Release Versioning

Release identity is generated from the commit:

```text
YYYYMMDD-HHMMSS-<8hex>
```

The timestamp is the UTC commit timestamp. The suffix is the first eight
hex characters of the commit hash. There is no hand-maintained `VERSION` file.

After publication, follow the [shared attestation verification guide](https://github.com/cgraf78/actions/blob/main/docs/workflow-api.md#verifying-published-attestations)
to verify downloaded assets against this source repository and the shared
signer workflow commit pinned at the release tag. Use the release-time pin
when verifying older releases.

## Site Config

By default, `grafhome-ca` reads site config from:

```text
${XDG_CONFIG_HOME:-~/.config}/grafhome-ca/
  config/deployment.env
  policy/ca.toml
  policy/users.toml
  policy/hosts/<host>.toml
```

The config root can be overridden for tests, examples, or private repos:

```sh
grafhome-ca check --config-root /path/to/site-config
```

Policy files are typed TOML and support comments. `ca.toml` owns global CA
endpoints and provisioners, `users.toml` owns stable user identities, and each
host manifest owns that machine's principals, roles, enrollment permissions,
and destination login accounts. Each document has a corresponding JSON Schema
under `schemas/policy/`. The canonical keyed user schema is versioned under
`schemas/policy/canonical/`; the original public schema URLs remain compatibility
entry points for legacy editor and validator integrations. See
[`docs/configuration.md`](docs/configuration.md) for the document shape and an
example.

Canonical policy defaults lifecycle status to active, derives provisioner types
from their roles, and defaults a user principal to its table key. Use
`ssh_roles = ["server", "client"]` for explicit host capabilities and
`enrollment = true` for ordinary user enrollment permission. Migration omits
those inherited values while retaining explicit non-active states, exceptional
enrollment options, host principals, login accounts, and renewal overrides.

New binaries retain read compatibility with the legacy six-file layout for a
binary-first rollout. Convert a validated legacy config into a new directory
without modifying the source:

```sh
grafhome-ca migrate policy \
  --config-root /path/to/legacy-site-config \
  --out-dir /path/to/review/policy
```

The destination must not exist. Migration stages every document beside the
destination, parses and semantically validates the canonical result, then
renames the complete policy directory into place. Review the resulting diff
and cut the private policy over atomically. The structural conversion does not
preserve legacy TOML comments, so carry forward any rationale that remains
useful during review. Canonical and legacy documents may not be mixed in one
config root.

Runtime firewall, Apache, systemd, and DNS changes remain owned by private
configuration management. `ssh enroll host` deliberately installs only the
device-bound OpenSSH files required for certificate operation, validates
`sshd`, and reloads it.

- Rendered sshd fragments are accompanied by placeholder trust/revocation files
  so installing a reviewed fragment cannot fail because `TrustedUserCAKeys` or
  `RevokedKeys` points at a missing path. Rollout must replace
  `user_ca_keys.pem` with the exported SSH user CA public key before certificate
  auth is expected to work.
- Rendered SSH client fragments point at
  `${GRAFHOME_CA_SSH_TRUST_DIR}/ssh_known_hosts`, and rendering writes an
  empty placeholder there. Because the fragment trusts managed servers only
  through that file (next item), a client running it beside the empty
  placeholder rejects every managed server. Install the populated host-CA
  known-hosts file together with the fragment, never the fragment alone.
  `ssh apply` and `ssh enroll host` do this and check the CA's keys first.
- Rendered SSH client fragments also make every SSH server principal CA-only.
  A `Match final host` block, built from the same principal list as the
  `@cert-authority` line, sets `UserKnownHostsFile none`, limits
  `GlobalKnownHostsFile` to the Grafhome trust file (so the system
  `ssh_known_hosts` is ignored too), and sets `StrictHostKeyChecking yes`,
  `VerifyHostKeyDNS no`, `KnownHostsCommand none`, and `UpdateHostKeys no`
  for those names. A missing, expired, revoked, or misnamed host certificate
  then fails the connection instead of falling back to a saved plain key, an
  SSHFP record, or a prompt to save one. `final` evaluates the block after
  `HostName` substitution and hostname canonicalization, so aliases whose
  `HostName` is a principal are covered. Names that do not exactly match a
  principal (another alias, a trailing dot) keep normal known-hosts checking.
  Only host verification changes; user authentication is untouched.
  - The fragment needs OpenSSH 8.5 or newer on every client
    (`KnownHostsCommand`; `Match final` needs 8.0). Older clients reject an
    unknown keyword and would fail every connection, not just managed ones.
  - Host principals must be lowercase host names or addresses (`a-z`,
    `0-9`, `.`, `-`, `_`, `:`, starting with a letter or digit). ssh
    lowercases the name it dials but compares certificate principals
    exactly, a comma, space, wildcard, or `!` would change which hosts an
    OpenSSH pattern list trusts, and every host's principals also form the
    CA's SSH host allowlist, where a wildcard would widen what it may issue.
  - OpenSSH keeps the first value it obtains and reads `~/.ssh/config` before
    `ssh_config.d`, so a user `Host` block that sets these options for a
    managed name overrides this policy for that user.
  - `ssh apply` and `ssh enroll host` refuse to install client trust when
    the CA returns no SSH host CA key or a line that is not an OpenSSH public
    key, because ssh skips unparsable lines and an empty trust file would
    reject every managed server. Enroll a new server (`ssh enroll host`) before its principals
    reach clients' policy; until then clients refuse to connect to it.
  - To reach a host while its certificate is broken (for example to renew
    it), override the policy for one connection after checking the key
    fingerprint by another route: `ssh -o UserKnownHostsFile=~/.ssh/known_hosts
    -o StrictHostKeyChecking=ask <host>`. Command-line options take
    precedence over every config file, but `-o` does not reach a `ProxyJump`
    hop. Repair a broken jump host by connecting to it directly, or carry the
    override into the hop with `-o ProxyCommand='ssh -o
    UserKnownHostsFile=~/.ssh/known_hosts -o StrictHostKeyChecking=ask -W
    %h:%p <jump>'`.
- Rendered sshd fragments include `HostCertificate` for the certificate derived
  from `GRAFHOME_CA_HOST_KEY_PATH`. `ssh enroll host` issues the initial host
  certificate before activating that fragment.

No private CA keys, SSH private keys, passwords, provisioner secrets, or tokens
belong in this repo.

Rendered JWK provisioner entries are whole-object
`RUNTIME_SECRET_PLACEHOLDER:*_JSON` markers. Those markers are intentionally not
usable Step provisioners; rollout code must replace each marker with the
complete Smallstep JWK provisioner object, including the public `key`,
policy-derived claims, and issuance templates, during an operator-reviewed
deployment step. `materialize` deliberately omits `encryptedKey`; enrollment
tokens are signed by the root-run CLI using the server-local private JWK and its
independent password.

`materialize-test-ca-fixture` is not deployable CA state. It rewrites CA key,
database, SSH CA key, and bind-address fields to fixture-only values, uses
deterministic public JWKs, and omits private JWK material and `encryptedKey` so
tests can validate config shape without checking in provisioner issuance
credentials. Runtime rollout must still replace the placeholders in rendered
deployment files with operator-generated Smallstep provisioner objects.

## Development

```sh
cargo test --locked
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
```

CI runs more than this, including opt-in OpenSSH and `step-ca` integration
tests; see [`AGENTS.md`](AGENTS.md).

## License

MIT. See [`LICENSE`](LICENSE).
