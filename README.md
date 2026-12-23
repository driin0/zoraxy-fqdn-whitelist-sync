# FQDN Whitelist Sync — a Zoraxy plugin

Keeps a Zoraxy access-control whitelist in sync with the IPs a set of FQDNs
resolves to, and with the published ranges of known CDN providers. Point it
at a dynamic-DNS name and the whitelist follows that host as its address
changes, without anyone editing rules by hand.

Built for the case where the people who must reach a service sit behind
dynamic residential addresses — a DDNS name per site, and the whitelist keeps
up on its own.

![The plugin's panel in Zoraxy. Cloudflare's twenty-two published ranges and three of four FQDNs are synced into the Default rule's whitelist — one name resolving to two addresses, another to both an IPv4 and an IPv6 — while the fourth, a roaming laptop whose DDNS has fallen back to a sentinel address, is reported offline and left unauthorised. Under the table, an expanded "How the sync works" panel lists what the plugin guarantees.](docs/panel.png)

## What it guarantees

- **It fails closed on FQDNs.** When a name stops resolving, its addresses
  lose their authorisation. A DNS outage narrows access, it never widens it.
  Provider ranges follow the opposite policy, for the reason given below.
- **A grace window for ambiguity.** When a lookup fails in a way that leaves
  the answer *unknown* (a timeout, a server failure) rather than *negative*,
  the last known addresses are kept for a configurable window — one hour by
  default — so a flaky resolver does not lock people out. An authoritative
  NXDOMAIN is not ambiguous and revokes immediately.
- **It only touches its own entries.** Every entry it adds is tagged with a
  `fqdn-sync:<owner>` comment, where the owner is the FQDN or provider id
  that authorised it. Entries added by an administrator are never modified
  or removed.
- **It never authorises an unroutable address or range.** DDNS providers
  publish sentinels such as `192.0.2.1` for an offline device, and a host that
  failed DHCP self-assigns a link-local address. Whitelisting those would
  authorise the wrong thing, so an FQDN resolving only into such ranges is
  reported as offline instead — and a published provider prefix that *overlaps*
  one is refused and removed on the next cycle, which the panel marks
  **blocked**. This is the one thing that does revoke a provider range. The list
  is configurable.
- **It converges, so nothing it owns stays wrong for long.** Each cycle it
  reads the rule's whitelist and makes it match what is configured — it does
  not apply changes and hope they stuck. An entry of its own that goes missing
  is restored on the next tick, and one it removed that comes back is removed
  again, whatever the cause: a hand edit, a restart, or a write discarded
  somewhere underneath. Its exposure to anything like that is one interval,
  thirty seconds by default. Entries it does not own are outside this, since it
  never touches them.
- **A provider list that cannot be fetched never revokes.** Published CDN
  ranges are refetched on their own slow timer; if a fetch fails, or returns
  anything anomalous, the ranges already authorised stay authorised and the
  panel marks them stale. If none were authorised yet — a first fetch failing
  after a restart — the row is marked failed and nothing is authorised for that
  provider. A whitelist source whose failure took the site down would be worse
  than one that goes briefly out of date.

## Requirements

Zoraxy v3.3.3 or later. Verified against v3.3.3 and the v3.3.4 release
candidates, most recently v3.3.4-rc3.

Builds are published for `linux/amd64`, `linux/386`, `linux/arm`,
`linux/arm64`, `linux/mipsle`, `linux/riscv64` and `windows/amd64` — the
platforms Zoraxy itself ships for. `linux/amd64` and `linux/arm64` have been
run against a live Zoraxy, the latter on a Raspberry Pi 5 and a Pi 3 among
others. The `linux/arm` and
`windows/amd64` builds have been executed on real hardware — a Raspberry Pi 2
and Windows 11 — far enough to confirm they start and introspect correctly, and
on Windows to confirm the plugin stops cleanly when asked, but neither has run
against a live Zoraxy. The remaining three are the same source cross-compiled,
with no platform-specific code, but untested.

## Install

### From the Zoraxy plugin manager

Once the plugin is listed in the official registry, find "FQDN Whitelist Sync"
in the plugin list and install it. Zoraxy downloads the binary for your
architecture, makes it executable and places it in its own plugin folder.

### Manually

Release assets are named `fqdn_whitelist_sync_<os>_<arch>` — for example
`fqdn_whitelist_sync_linux_amd64`, or `fqdn_whitelist_sync_windows_amd64.exe`.
Download the one for your platform from the
[latest release](https://github.com/driin0/zoraxy-fqdn-whitelist-sync/releases/latest).

**Zoraxy's rule is that the binary is named after the folder holding it.** The
name itself is yours to choose — the plugin manager uses the display name,
spaces and all — so pick one and use it for both:

    plugin/
    └── fqdn-whitelist-sync/
        └── fqdn-whitelist-sync

So rename the downloaded file to match the folder you put it in, make it
executable (`chmod +x fqdn-whitelist-sync`) and restart Zoraxy. On Windows keep
the `.exe` on both and skip the `chmod`.

If you want the icon in the plugin manager, put [`icon.png`](icon.png) in the
same folder. Installing through the plugin manager instead fetches it for you.

To update, replace the binary, re-apply `chmod +x`, and restart Zoraxy.

If you installed manually and later switch to the plugin manager, remove your
folder first: the manager creates its own — `plugin/FQDN Whitelist Sync/` — and
two copies of the same plugin ID will collide.

## Configure

Enable the plugin in Zoraxy, then open its UI to add rules. Each rule pairs a
Zoraxy access-rule ID with the FQDNs and provider ranges that should be
synced into it.

**Also enable Whitelist mode on the target access rule.** Without it, the
whitelist is maintained but does not restrict anything — the plugin's UI warns
when it detects this.

The plugin writes `config.json` next to its binary on first start:

| Key | Meaning | Default |
|---|---|---|
| `schema` | The configuration format, written by the plugin on every save. A file without it is schema 1. Leave it alone. | `1` |
| `interval_seconds` | How often to re-resolve and reconcile. Minimum 15. | `30` |
| `dns_servers` | Resolvers to query, in order. Empty means the system resolver. Used for FQDN lookups only — provider lists are always fetched through the system resolver. | system |
| `dns_failure_grace_seconds` | How long to keep the last known IPs when a lookup fails ambiguously. `0` fails closed at once. | `3600` |
| `unroutable_cidrs` | Ranges that must never be authorised. An explicit empty list disables the check. | RFC 5737, loopback, link-local, and other sentinels |
| `provider_interval_seconds` | How often published provider ranges are refetched. Minimum 3600. | `43200` |
| `rules[].rule_id` | Zoraxy access-rule ID. `default` is the global rule. | — |
| `rules[].fqdns` | FQDNs whose resolved IPs sync into that rule. | — |
| `rules[].providers` | Known provider ids whose ranges sync into that rule. Currently `cloudflare`. | none |

Private RFC 1918 ranges are deliberately *not* in the unroutable defaults: an
internal FQDN resolving into private space is a case worth syncing.

## Provider ranges

Besides FQDNs, a rule can sync the published IP ranges of known CDN
providers — currently Cloudflare. Enable it per rule from the plugin's UI, or
by adding the provider id to `rules[].providers`.

The set of available providers is fixed in the plugin, not a URL the operator
supplies: on a whitelist, whoever controls the source controls who gets in,
so the list of sources is not something a config file should be able to
redirect.

Removing the plugin does not remove the entries it added. Zoraxy stops the
plugin and revokes its API key, but the whitelist entries stay in the access
rule — its provider prefixes, twenty-two for Cloudflare today. Delete them from the
Access Rules panel if you no longer want them.

## The rule view

Each rule in the panel has an **All entries on this rule** view: a read-only
list of every IP entry on the Zoraxy access rule, the plugin's and the
administrator's, with who owns each and what the plugin makes of it. Countries
are listed underneath, upper case; the plugin does not manage them. The entries
are always listed; the notes that compare them with what the plugin wants come
from the last cycle, and when there is none to compare with a line above the
table says why: no cycle has run yet since the plugin started, the plugin has
no FQDN or provider on this rule, or the last cycle could not read the rule's
whitelist. If the view itself cannot read the rule it says so rather than
showing an empty list. An empty table would read as "nothing is whitelisted".

The notes on an entry:

| Note | Meaning | What to do |
|---|---|---|
| also added by hand (wanted by …) | An entry added by an administrator holds an address or range the plugin also wants (a "manual duplicate"). Usually it is the only entry for that address: the plugin does not add its own beside an entry that already authorises it. | Nothing needs fixing. Removing the name or provider from the plugin will not revoke the address, because the manual entry is what authorises it. Delete the manual one if that is not what you want; the plugin then adds its own on the next cycle. |
| deleted outside the plugin and restored on … | A managed entry was removed in Zoraxy and the plugin put it back on the next cycle (shown for 24 hours, and not across a restart). | If you wanted it gone, remove the FQDN or provider from the plugin. |
| already covered by | The entry lies inside a wider range that is also on the rule. | Informational. The narrower entry is redundant, not wrong. |
| no longer wanted, being removed | The plugin owns the entry but no longer wants it (the name stopped resolving to it, the range was withdrawn or blocked). | Nothing; it goes on the cycle. |
| not wanted by what this version can read, removal suspended | The same, on a configuration written by a newer version: removals are suspended (see below), so the entry stays. | Reinstall the newer version, or nothing. |
| Zoraxy does not match a bare IPv6 address, it needs … | An entry added by hand holds an IPv6 address without a prefix length. Zoraxy matches an entry either as four dotted IPv4 octets or as a CIDR, so this one authorises nothing. If the plugin wants the address it adds its own CIDR beside it. | Replace it with the CIDR shown (the `/128` of the address), or delete it. |
| not analysed | The entry is neither an address nor a CIDR, typically a Zoraxy wildcard such as `192.168.1.*`. It is listed but not compared with anything. | Nothing; waiting does not change it. |

## Managed entries are edited in the plugin, not in Zoraxy

Entries whose comment starts with `fqdn-sync:` belong to the plugin, and
the plugin converges them to what is configured on every cycle. Changing one in
Zoraxy's Access Rules panel is not an edit, it is a disagreement the plugin
resolves, usually by undoing it. What happens today, with FQDN and provider
entries (statics do not exist yet):

| What you do in Zoraxy | What happens |
|---|---|
| Delete a managed entry | It is restored within one interval and the view notes "restored". |
| Delete it and add a different IP | The old entry comes back and the new one is yours: both stay authorised. |
| Add the same address again, written the same way, with another comment | Zoraxy keeps one entry per address string and overwrites its comment, so the managed entry itself becomes a manual one ("manual duplicate"). The address stays authorised, but the plugin no longer owns it: removing the FQDN or provider will not revoke it. |
| Add the same address in another form (`1.2.3.4` beside `1.2.3.4/32`) | These are two different keys, so both stay, and yours is marked "manual duplicate". A bare IPv6 address is the exception: it authorises nothing, so it is marked as needing its `/128` instead. |
| Add an entry whose comment starts with `fqdn-sync:` | The plugin treats it as its own and removes it on the next cycle if it does not want it. Never write that prefix by hand. |

To change what is authorised, change the FQDNs or providers of the rule in the
plugin's panel.

## A configuration from a newer version

`schema` says which format `config.json` is in. If you go back to this version
after a newer one has saved the file (the schema number is higher than the one
this binary knows), the plugin cannot tell what the file wants: it may hold
sources this version does not understand. So it takes the safe side:

- **Removals are suspended.** Nothing is revoked, because an entry it cannot
  account for might be wanted by a source it cannot see. The one exception is
  an owned entry inside `unroutable_cidrs`, which is never allowed.
- **The panel is read-only.** It shows a red banner saying the configuration
  was written by a newer version (nothing is revoked except addresses in the
  never-authorise list), and every change is refused with an error, because
  saving would drop whatever this version does not read.
- What this version does understand is still synced, and the rule view still
  works; it marks owned entries this version does not want as "removal
  suspended".

Upgrade the plugin again to leave this state.

## Build

```sh
go build .
```

No external dependencies.

## Test

```sh
go test ./...
```

The end-to-end suite starts a real Zoraxy with the freshly built plugin
installed, so the plugin's writes travel Zoraxy's plugin API with the key
Zoraxy issued it. It runs against Zoraxy v3.3.5 and v3.3.6-rc1, one binary per
run. It needs Node 20+ and a Zoraxy built from a release tag. Build each in a
detached worktree at the tag: a working checkout of Zoraxy is not the tagged
release, and a suite run against it measures the wrong tree.

```sh
git -C <zoraxy checkout> worktree add --detach <dir>/zoraxy-v3.3.5 v3.3.5
(cd <dir>/zoraxy-v3.3.5/src && go build -o zoraxy .)
ZORAXY_BIN=<dir>/zoraxy-v3.3.5/src/zoraxy node --test e2e/*.test.js
```

Repeat with `v3.3.6-rc1` for the second. Remove a worktree with
`git -C <zoraxy checkout> worktree remove <dir>/zoraxy-v3.3.5` when you are done.

Without `ZORAXY_BIN` every test is skipped and the run exits 0. Each run leaves
its Zoraxy directory, logs included, under `$TMPDIR/fqdn-sync-e2e/`; runs older
than a day are swept.

## Licence

Copyright (C) 2026 Riccardo Riina (driin0)

**AGPL-3.0-or-later**, the same licence as Zoraxy itself.

That is not only symmetry. `mod/zoraxy_plugin/` is copied verbatim from
Zoraxy's source tree, so that code is AGPL wherever it travels; matching the
licence means there is nothing to reconcile and no exception to maintain. See
NOTICE.

Releases up to and including v1.2.0 were published under the MIT licence.
That grant is not withdrawn — it stands for the versions it was made under.

The licence text travels inside the binary. Release assets are bare binaries —
Zoraxy's registry indexer builds direct download URLs, so nothing can be
wrapped in an archive carrying a LICENSE beside it — and AGPL §4, reached
through §6, requires a copy of the License to reach whoever receives the object
code. LICENSE and NOTICE are therefore embedded and served by the running
plugin:

| Path | Serves |
| --- | --- |
| `/plugin.ui/io.github.driin0.zoraxy.fqdn_whitelist_sync/license` | the AGPL-3.0 text |
| `/plugin.ui/io.github.driin0.zoraxy.fqdn_whitelist_sync/notice` | NOTICE |

Both are relative to the Zoraxy admin origin: Zoraxy strips `/plugin.ui/<id>`
and proxies what is left onto the plugin's own `/ui`, so the `/ui` does not
appear in the address.

The offer of the complete corresponding source that AGPL §13 requires of a
program used over a network is the repository link in Zoraxy's plugin manager,
which comes from this plugin's own `.introspect` declaration. It is not
repeated inside the panel: Zoraxy sandboxes the plugin iframe
`allow-scripts allow-same-origin`, so a link with `target="_blank"` is blocked
for want of `allow-popups` and does nothing at all when clicked, while
navigating the frame to GitHub is refused by its `frame-ancestors 'none'`. A
link that looks right and silently does nothing is a worse offer than the
working one the plugin manager already shows.
