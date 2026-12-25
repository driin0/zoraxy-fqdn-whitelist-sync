# FQDN Whitelist Sync — a Zoraxy plugin

Keeps a Zoraxy access-control whitelist in sync with the IPs a set of FQDNs
resolves to, and with the published ranges of known CDN providers. Point it
at a dynamic-DNS name and the whitelist follows that host as its address
changes, without anyone editing rules by hand.

Built for the case where the people who must reach a service sit behind
dynamic residential addresses — a DDNS name per site, and the whitelist keeps
up on its own.

![The plugin's panel in Zoraxy, on the Default rule's page. The sidebar lists the rules, the templates, the settings, and import and export; the page shows the rule's seven sources, the 30 addresses on its whitelist, and the two countries and the local network that Zoraxy also lets in. A template, Offices, is unfolded into its two FQDNs, one resolving to two addresses, the other authorised with the whole IPv6 network around its address. Below it, a laptop with both an IPv4 and an IPv6 address, another whose DDNS has fallen back to a sentinel address, reported offline and left unauthorised, a third FQDN, Cloudflare's twenty-two published ranges collapsed to a count, and a static range with a note.](docs/panel.png)

## What it guarantees

- **It fails closed on FQDNs.** When a name stops resolving, its addresses
  lose their authorisation. A DNS outage narrows access, it never widens it.
  Provider ranges follow the opposite policy, for the reason given below.
- **A grace window for ambiguity.** When a lookup fails in a way that leaves
  the answer *unknown* (a timeout, a server failure) rather than *negative*,
  the last known addresses are kept for a configurable window — one hour by
  default — so a flaky resolver does not lock people out. An authoritative
  NXDOMAIN is not ambiguous and revokes immediately. IPv4 and IPv6 are looked
  up apart: when only one of the two fails, its last known addresses are kept
  through a window of their own while the other follows the answers. Once that
  window ends, the family that answers counts as the whole answer.
- **It only touches its own entries.** Every entry it adds is tagged with a
  `fqdn-sync:<owner>` comment, where the owner is the FQDN or provider id
  that authorised it, or `static`. Entries added by an administrator are never modified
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

Zoraxy v3.3.3 or later. Verified against v3.3.3, v3.3.4,
v3.3.5 and v3.3.6-rc1.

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

Find "FQDN Whitelist Sync" in the plugin list and install it. Zoraxy downloads the binary for your
architecture, makes it executable and places it in its own plugin folder.

### Manually

Release assets are named `fqdn_whitelist_sync_<os>_<arch>` — for example
`fqdn_whitelist_sync_linux_amd64`, or `fqdn_whitelist_sync_windows_amd64.exe`.
Download the one for your platform from the
[latest release](https://github.com/driin0/zoraxy-fqdn-whitelist-sync/releases/latest).

**Zoraxy's rule is that the binary is named after the folder holding it.** The
name itself is yours to choose — the plugin manager uses the display name,
spaces and all — so pick one and use it for both:

    plugins/
    └── fqdn-whitelist-sync/
        └── fqdn-whitelist-sync

So rename the downloaded file to match the folder you put it in, make it
executable (`chmod +x fqdn-whitelist-sync`) and restart Zoraxy. On Windows keep
the `.exe` on both and skip the `chmod`.

If you want the icon in the plugin manager, put [`icon.png`](icon.png) in the
same folder. Installing through the plugin manager instead fetches it for you.

If you installed manually and later switch to the plugin manager, its folder
is its own, `plugins/FQDN Whitelist Sync/`, and two copies of the same plugin
ID collide. Your rules are in `config.json`, inside your folder, so:

1. Stop Zoraxy and move `config.json` somewhere safe.
2. Remove your folder, start Zoraxy and install from the plugin manager.
3. Stop Zoraxy, put `config.json` in the new folder and start it again.

### Update

**Never uninstall the plugin to update it.** Uninstalling deletes its folder,
`config.json` included.

- **From the plugin manager** (Zoraxy v3.3.4 or later): use its update. The
  configuration stays.
- **By hand** (always on Zoraxy v3.3.3, which has no update of its own): stop
  Zoraxy, replace the binary, re-apply `chmod +x` and start Zoraxy.

From v1.2.1, nothing changes until you save something in the panel: the
configuration loads as it is and the same addresses stay authorised. The one
exception is a dotted name that resolved only through a search domain of the
system's resolver (`resolv.conf`): it is now looked up as written, so its
addresses are revoked on the first cycle. Write it in full. The first save
writes the new format, which v1.2.1 cannot read, and keeps the old file as
`config.json.schema-1.bak` (see
[Going back to an older version](#going-back-to-an-older-version)).

## Configure

Enable the plugin in Zoraxy, then open its UI to add rules. Each rule pairs a
Zoraxy access-rule ID with the FQDNs, provider ranges, static addresses and
[templates](#templates) that should be synced into it.

**Also enable Whitelist mode on the target access rule.** Without it, the
whitelist is maintained but does not restrict anything — the plugin's UI warns
when it detects this.

### The panel

A sidebar on the left is the navigation: the **Rules**, each with a dot for
the state of its sources and the number of addresses it authorises (rules with
nothing to sync are folded under *Rules without sources*), the **Templates**,
each with where it is used, **Import / export** and **Settings**. Under it, when the last cycle ran
and when the next one is due, with a button to run one now. The page shown is
kept in the address, so a reload stays where it was.

- **A rule's page** has a header with its counts (the sources, each counted
  once, the templates' own included; every address on the rule's whitelist, and
  how many of them are manual; who else gets in, as flags with their codes and a network icon;
  and anything offline, failed or to review) and, under them, the
  text of any sync error no source accounts for — Zoraxy refusing an add or a
  remove, a template cycle — so a red dot can always be read. One **Add a source**
  box — a hostname is added as an FQDN, an IP or CIDR as a static address —
  and **Attach template or provider** beside it. Two tabs follow: **Sources**,
  one row per source with its addresses and status (a template's row unfolds
  into the sources it brings), and **Effective whitelist**, every entry Zoraxy
  holds on the rule (see [The rule view](#the-rule-view)). Each row's **⋯**
  holds its actions: open or detach a template, remove a source, add or move
  it to a template. To act on several rows at once, select them (see
  [Selecting rows](#selecting-rows)).
- **A rule deleted in Zoraxy** stays listed, since its sources are still in the
  plugin's configuration, and its page says that Zoraxy no longer has it. From
  there you can save its sources as a template, or **forget** the rule: that
  drops it from the plugin's configuration and writes nothing to Zoraxy.
- **A template's page** has the same layout: its sources, the rules it
  reaches, and the same add box. Every change made there is previewed against
  those rules before it is saved.
- **Settings** is one page with one **Save**: name resolution, providers, and
  the never-authorise list. It counts the changes not yet
  saved, and leaving the page with some asks whether to discard them.
- **One dialog** shows every preview and confirmation, always in the part of
  the frame you are looking at, however far the page is scrolled.

The dot is the state of the rule's sources and nothing else: green when they
are all synced, amber while one is degraded (grace, stale, blocked, removals
suspended), red when one failed, and a filled grey dot, pending, until the
rule's sources have been checked for the first time. A device its DDNS reports
offline is an expected state, not a fault: its own row keeps a hollow grey
ring and the rule's header counts it, but the rule's dot stays green. The dot
is a hollow grey ring only when every source of the rule, its own and its
templates', is offline. A template's row in the sources table aggregates its
sources the same way. Entries to tidy up (a manual duplicate, a removal pending) are not
faults: they are counted on the rule's own page, never in the dot. Below 760 px of width the
sidebar becomes a switcher above the page, with the same sections.

### Selecting rows

The three tables that act on many rows at once — a rule's **Sources**, a
template's sources, and the **Effective whitelist** — select rows the same
way.

- **The first column is the selection.** The whole cell is the target, at
  least 40×40 px however tall the row, so you do not have to aim for the box.
  Every row has the column, so the table stays aligned; a row that cannot be
  selected leaves it empty (a template's row, an entry the plugin manages),
  or shows a greyed box whose reason is its
  tooltip (a second spelling of an address already selected for adoption).
- **The header's box** selects every row the filter shows, or clears them;
  it is half-filled when only some are selected.
- **Shift+click** gives every row between the last one you clicked and this
  one the state this one takes: all selected, or all cleared. It never selects
  the rows' text.
- **Esc** clears the selection of the table you are in, unless a menu, a
  dialog or a note being edited is open: then it closes that first.
- **The bar above the table** says how many rows are selected, and how many
  of them the filter hides, and holds the actions: **Add to template**,
  **Move to template** and **Remove** on a sources table, **Adopt** on the
  effective whitelist. An action that cannot apply is greyed, with its reason
  as the tooltip. **Clear** empties the selection and puts the focus back on
  the header's box. The bar keeps its height whether or not anything is
  selected, so selecting never moves the table under the pointer; below
  700 px the actions show short labels and Clear is an icon.

A selection belongs to the page's rule or template: it is kept while the panel
refreshes, loses the rows that disappear, and is cleared when you open another
rule or template.

The plugin writes `config.json` next to its binary on first start:

| Key | Meaning | Default |
|---|---|---|
| `schema` | The configuration format, written by the plugin on every save. This version reads and writes schema 4; a file without it is schema 1, and an older file is saved as 4 the next time the plugin writes it, after a [backup](#going-back-to-an-older-version). Leave it alone. | `4` |
| `interval_seconds` | How often to re-resolve and reconcile. Minimum 15. | `30` |
| `dns_servers` | Resolvers to query, in order: the next one is asked when a server does not answer, or answers for one address family only and fails for the other. Empty means the system resolver. Used for FQDN lookups only — provider lists are always fetched through the system resolver. | system |
| `dns_failure_grace_seconds` | How long to keep the last known IPs when a lookup fails ambiguously. `0` fails closed at once. | `3600` |
| `unroutable_cidrs` | Ranges that must never be authorised. An explicit empty list disables the check. | RFC 5737, loopback, link-local, and other sentinels |
| `provider_interval_seconds` | How often published provider ranges are refetched. Minimum 3600. | `43200` |
| `rules[].rule_id` | Zoraxy access-rule ID. `default` is the global rule. | — |
| `rules[].fqdns` | FQDNs whose resolved IPs sync into that rule, each `{"name": "…", "note": "…", "ipv6_network": true}`; the note and `ipv6_network` are optional. A bare string, the older form, is still read. See [Notes on FQDNs](#notes-on-fqdns) and [The IPv6 network behind an FQDN](#the-ipv6-network-behind-an-fqdn). A name the panel would refuse, such as `nas` or one with an underscore, is still looked up when written here by hand; only a dotted name skips the resolver's search list. | — |
| `rules[].providers` | Known provider ids whose ranges sync into that rule. Currently `cloudflare`. | none |
| `rules[].static` | Static addresses authorised on that rule, each `{"cidr": "…", "note": "…"}`. See [Static addresses](#static-addresses). | none |
| `rules[].templates` | Ids of the templates applied to that rule. | none |
| `templates[]` | Named sets of sources, each `{"id", "name", "templates", "fqdns", "providers", "static"}`. See [Templates](#templates). Edit them from the panel: an id is generated, and a change is previewed before it is saved. | none |

Private RFC 1918 ranges are deliberately *not* in the unroutable defaults: an
internal FQDN resolving into private space is a case worth syncing.

## Notes on FQDNs

A hostname does not say who or what is behind it. An FQDN of a rule or of a
template can carry a note, as a static does: type it next to the hostname when
you add it, or use **Edit note** in the FQDN's ⋯ menu at any time. The rule's
Sources table shows it under the name (`FQDN · notebook, accounting`).

- **It is for you only.** The note stays in the plugin's config; the entry's
  comment in Zoraxy is `fqdn-sync:<fqdn>` whatever the note says. Writing one
  changes no address, so it is saved at once, with no preview, and it does not
  restart the [grace period](#what-it-guarantees) of an FQDN that is failing to
  resolve.
- An empty note clears it; a note is at most 200 characters, with no control
  characters.
- **It follows the FQDN** when you copy or move it, save a rule as a template,
  unpack a template, export and import. Where both sides have the FQDN under
  different notes, the target's is kept and the preview names the other.
- An FQDN a template brings shows the note it has there; edit it on the
  template's page.

## The IPv6 network behind an FQDN

Over IPv4 the devices of a home or an office share the router's address, so
authorising the router's hostname lets them all in. Over IPv6 each device has
an address of its own, and the router's authorises the router alone. The
Sources table says so under the FQDN: `IPv6: this address only`.

**Allow its whole IPv6 network…**, in the FQDN's ⋯ menu, authorises the `/64`
around each IPv6 address the name resolves to, in place of the address. The
panel previews the change before saving it. When the address moves to another
network the entry follows it, which a static address would not do. IPv4 is not
affected.

- **Use it for the router of a site you control.** On a phone or a laptop it
  would let in whatever network the device happens to be on, and on a server
  perhaps its neighbours at the hosting provider. It is off by default.
- The size is always `/64`, one local network.
- A network that overlaps the never-authorise list is refused: the address
  alone is authorised, and the rule's page says so. The same goes for an
  address whose `/64` is not one site's, such as a link-local one or an IPv4
  address translated by NAT64 (`64:ff9b::/96`). A NAT64 prefix of your own
  network is not recognised: put it in `unroutable_cidrs`.
- While DNS is failing, turning it on widens nothing: the network is added once
  the name resolves again. Turning it off leaves the last known address. After a
  restart of the plugin that address is not known until the name resolves
  again, so turning it off then revokes the network and leaves nothing. The same
  happens to a name that got in through a network shared with another source, if
  that source is removed in the meantime.
- **It follows the FQDN** when you copy, move, unpack, export and import it.
  Where a rule reaches the same FQDN more than once, directly or through
  templates, one of them having the option is enough: turning it off in one
  place leaves the network allowed, and the preview says so.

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

## Static addresses

A static is an IP address or CIDR you authorise on a rule directly, with no
FQDN or provider behind it: an office with a fixed address, a monitoring
service. Type it in the rule's **Add a source** box in the panel, with an
optional note, or put it in `rules[].static`.

- **It is saved in canonical form, and the panel shows that form back.** A
  bare address becomes its `/32` or `/128` (`10.20.0.7` is saved as
  `10.20.0.7/32`), and a CIDR typed with host bits is reduced to its network
  (`10.30.0.5/24` is saved as `10.30.0.0/24`). The same address written two
  ways is one static: adding it again is refused.
- **There is a width floor: `/8` for IPv4, `/32` for IPv6.** A wider static is
  refused. Refusing only `/0` would be bypassed by two `/1`s, and a `/8` is
  already far wider than any one operator's addresses.
- **The never-authorise list applies.** A static that overlaps
  `unroutable_cidrs` is refused when you add it. If the list changes later, or
  the config is edited by hand, the check runs again every cycle: the static is
  marked **blocked**, not authorised, and its entry is revoked if it was there.
- **Its entry carries the comment `fqdn-sync:static`.** The note stays in the
  plugin's config and is never written to Zoraxy. Write or change it at any
  time with **Edit note** in the static's ⋯ menu on the rule's (or the
  template's) Sources table: a note changes no address, so it is saved at once,
  with no preview, and Zoraxy's comment is left as it is. An empty note clears
  it; a note is at most 200 characters, with no control characters.
- **One address on a rule is one entry, and its marker names a source that
  wants it.** The source that wrote the entry keeps it while it still wants the
  address: if an FQDN or provider of the rule already had the address, the entry
  keeps that owner's marker when you add the static, and an entry written for
  the static keeps `fqdn-sync:static` when an FQDN or provider starts wanting it
  too. When the source the marker names stops wanting the address (removed from
  the rule, resolving elsewhere or answering NXDOMAIN, a static removed) and
  another source of the rule does, the next cycle rewrites the marker to name
  that one (a source known to want it comes before an FQDN that only keeps it
  through its grace window): a single write under the same key, so the entry never leaves the
  whitelist, and only the owner changes (an adopted entry's original comment
  stays after the marker). The rewrite happens in the cycle that sees the
  change (the one that runs right after a save, or the periodic one for a
  lookup that moved), so normally you never see it pending. Only when the write
  fails does the rule view show *Added for X; now kept for Y. The marker is
  updated on the next cycle.*, and the next cycle retries it. A marker naming a source whose state
  is unknown (a lookup that failed other than NXDOMAIN, in or out of its grace)
  is left alone, and nothing is relabelled on a rule whose removals are
  suspended. Each relabel is written to the plugin's log, and the rule's header
  says the last cycle's relabels beside what that cycle added and removed.
- **A static that does not parse** (possible only by editing `config.json` by
  hand) is shown as "cannot be read" and is not authorised, and the rule's
  removals are suspended until it is fixed or removed, because the cycle cannot
  know what the rule wants. The rule view says so above its table. Owned
  entries inside `unroutable_cidrs` are still revoked.

Change a static in the plugin, not in Zoraxy: the table under
[Managed entries are edited in the plugin](#managed-entries-are-edited-in-the-plugin-not-in-zoraxy)
applies to a static's entry exactly as to an FQDN's. Removing a static from the
panel revokes its entry on the next cycle, unless another FQDN or provider of
the rule still wants the address, or the rule is frozen (removals suspended).
A manual entry for the same address is never touched, so it keeps the address
authorised either way.

**Known limitation: right after a restart, the DNS grace covers only entries
that carry the FQDN's own marker.** An FQDN keeps through a DNS failure the
addresses of its last successful resolution, whatever marker their entries
carry: an address written for a static (`fqdn-sync:static`) or for another FQDN
that resolved to it first is protected all the same once that source is gone.
Grace only keeps: it holds the entries the plugin already has on the rule, and
never adds one — an address of the last resolution that is not on the rule as
the plugin's entry (a manual entry covers it, or the add failed) stays as it
is. That memory is not persisted, so after a restart, until the FQDN's first
successful resolution, only the entries whose marker names it are protected. A
provider is in the same position until its first successful fetch: its cache is
empty, and it keeps only the entries that carry its marker.

## Templates

A template is a named set of sources — FQDNs, provider ranges, static
addresses, and other templates — that you apply to any number of rules. Every
rule it is applied to wants its sources as if they were the rule's own: an
office's addresses kept in one place and applied to each service the office
uses. Create one with **New template** under *Templates* in the panel's
sidebar, edit its sources on its own page, and apply it to a rule from the
rule page's **Attach template or provider** menu.

- **Templates nest.** A template can include other templates. The depth is
  limited to four: rule → T1 → T2 → T3 → T4 is the deepest accepted. A cycle
  (a template that would end up including itself) is refused, and so is
  deleting a template that a rule or another template still uses: detach it,
  or unpack it everywhere (see *Copy and unpack*).
- **Names** are unique regardless of case, at most 60 characters, without
  control characters. Renaming one changes no address. There can be 2000 at
  most.
- **Templates are rows of the rule's sources.** A template applied to a rule
  is a row of its **Sources** tab, which unfolds into the sources it brings;
  its **⋯** opens the template's page or detaches it. The **Effective
  whitelist** tab says, for an entry a template wants, which way it arrives
  (`Office → Lavoro`), so an address is always traceable to the template that
  put it there.
- **Entries look the same.** A template's static is written as
  `fqdn-sync:static`, its FQDN as `fqdn-sync:<fqdn>`, its provider's ranges as
  `fqdn-sync:<provider>` — the same entries the rule's own sources would write.
  One address wanted by several sources is still one entry.
- **A reference to a template that does not exist** (possible only by editing
  `config.json` by hand) makes the rule incomplete: its removals are suspended
  until the reference is fixed, as for an unreadable static.

### Previews and revisions

A change to a template moves the whitelist of every rule it reaches, so every
change that can move a whitelist — applying or removing a template, adding or
removing a template's source, deleting a template — is shown first: per rule,
what would be added and removed, what cannot be predicted yet (an FQDN not
resolved), and what grace or a suspended removal would hold. Nothing is saved
until you confirm.

The preview is tied to the configuration it was computed from. Each save moves
the configuration's revision, and the confirmation carries the revision the
preview showed: if anything was saved in between, from another tab or another
administrator, the change is refused with *the configuration changed since the
preview — review it again*, and nothing is written. Preview again and confirm
what you now see. Two changes are saved directly: an FQDN or a static address
added to a rule, which moves that rule alone, and a note, which changes no
address.

### Add, move and remove sources

A rule's or a template's own sources can be handed to a template without
retyping them: from a row's **⋯** for one, or from the selection bar for many
(see [Selecting rows](#selecting-rows)). Each is one change and one
confirmation, previewed and bound to the revision like every other.

- **Add to template** copies the selected sources into a template you pick,
  or into a new one you name. The owner keeps them. Every rule the template
  reaches gains their addresses, and the preview lists those rules; a source
  the template already has is reported as already there (an FQDN that gains its
  [IPv6 network](#the-ipv6-network-behind-an-fqdn) is reported as added), and when an FQDN or a
  static is on both sides with different notes, the template's note is kept and the
  preview names the one dropped. A new template made this way is not attached
  anywhere.
- **Move to template** copies them in the same way and removes them from the
  owner, in one save. It only offers the templates the owner already uses,
  directly or through another template, or a new one, which is attached to
  the owner in the same save. That is what makes a move safe: the sources
  keep applying to the owner through the template, so its addresses do not
  change. Its Zoraxy entries stay as they are, same keys and same comments,
  because a marker names the source and never the template it comes through.
  The preview lists only the *other* rules the template reaches, which gain
  the addresses. FQDNs and statics move with their notes, verbatim.
- **Remove** takes the selected sources off the owner in one save, all or
  nothing. The preview lists the addresses that go; each entry is revoked on
  the next cycle, unless another source of the rule still wants it.
- **Remove duplicates of a template's sources.** When a template is attached
  and the owner also has some of the same sources as its own, the template
  row's **⋯** offers to remove them from the owner's own list; attaching a
  template that brings sources the owner already has offers the same in the
  attach dialog. The template still brings them, so no whitelist changes.

## Adoption and release

**Adopt** and **Release** move a static's entry between you and the plugin.
They apply to static addresses only, never to an FQDN's or a provider's
entries.

- **Adopt** takes a manual entry that a static of the rule — its own, or one a
  template brings — also wants (the rule view marks it "also added by hand"),
  and makes it the plugin's: its comment becomes `fqdn-sync:static` followed by
  the original comment, exactly as Zoraxy stored it (`Mario & Co` is stored as
  `Mario &amp; Co`, and adopted as `fqdn-sync:static Mario &amp; Co`). The
  address is never unauthorised in between: an entry already in canonical form
  only has its comment rewritten, and one stored in another form (a bare
  `10.40.0.1`) is added as its canonical form first, the old key removed only
  once the new one is listed.
  When applying a template finds manual entries equal to its statics, the
  preview offers to adopt them in the same confirmation.
- **Any manual entry the plugin could manage can be adopted directly**, with no
  static to add first. On the rule view, **Adopt** on such an entry — or
  select several and use **Adopt** in the selection bar — previews the change and, once you
  confirm, makes each entry a static of the rule itself (never of a template),
  and then adopts it as above. The dialog has a note field for each entry,
  filled in with the entry's comment as you read it (`Mario & Co`): keep it,
  change it, or write one where the entry has no description. The note goes
  into the plugin's configuration only; Zoraxy's comment is kept as it was,
  behind the marker, and the note can be edited later from the Sources table.
  The
  confirmation is bound to the entries you previewed: if one is edited or
  removed in Zoraxy in between, it is refused and asks you to review it again.
  The manual entries that cannot be managed say why in the view: a wildcard or
  anything else that is not an address or CIDR, a bare IPv6 address (it
  authorises nobody), an entry wider than /8 (IPv4) or /32 (IPv6), one in the
  never-authorise list, and an address another source of the rule already
  holds ("already authorised by" that FQDN or provider).
- **Duplicate spellings.** When the address is also listed by hand in another
  form (`10.40.0.7` beside `10.40.0.7/32`), adopting it removes that other
  manual spelling, but only after a re-read shows the adopted entry carrying
  the plugin's marker, and only if the confirmation named it: plain Adopt
  (otherwise one click) asks first and names each spelling it will remove with
  its comment, adopting as a static names them in its confirmation, and
  attaching a template lists, under the adoptions you tick, the spellings each
  removes. A spelling added in Zoraxy after the dialog was drawn, or one whose
  comment changed since, stays, and the outcome says it is still listed; the
  others are reported as "removed duplicate spelling 10.40.0.7". One entry is
  left for the address: the canonical one, which keeps its own comment behind
  the marker. The removed spelling's comment survives only when adopting as a
  static, as the static's note, and only if that spelling was the entry you
  chose to adopt; otherwise it is gone with the entry. Choose one spelling:
  once one is ticked, the others of the same address cannot be, and the server
  refuses two spellings of one address in the same adoption, naming both.
- **What adoption means afterwards:** the entry now follows the static. When
  nothing wants the address any more — the static removed, or the template
  that brought it detached from the rule — the plugin revokes it on the next
  cycle, as it would an entry it wrote itself. Before adopting, the entry
  stayed whatever happened to the static; that is the difference. If another
  source of the rule still wants the address, the entry stays and its marker is
  relabelled to that source; the original comment stays after the new marker,
  byte for byte, so Release (once a static owns it again)
  still gives it back.
- **Release** hands a managed static entry back: the marker is removed from the
  comment and the original comment, if the entry had one, is restored
  (`Mario &amp; Co` again); an entry the plugin wrote itself gets
  `released from fqdn-sync`. The entry stays authorised, as a manual entry: the
  plugin never removes it, and if a static still wants the address the view
  marks it "also added by hand".

Both run on the sync loop, before the next cycle, so a cycle never sees half of
one. The panel follows them and reports each entry as done, skipped (with why)
or failed.

## Copy and unpack

Five actions move sources around without retyping them. Each is one change,
previewed like any other: the preview lists what would arrive, what is already
there, and what was skipped, and nothing is saved until you confirm.

| Action | Where | What it does |
|---|---|---|
| **Add sources from another rule** | the rule's **⋯** | Copies that rule's own FQDNs, providers, statics and template references into this rule. |
| **Add another rule's manual entries as statics** | the rule's **⋯** | Turns that rule's manual whitelist entries into statics of this rule. They stay manual there. |
| **Save as template** | the rule's **⋯** | Makes a new template from the rule's own sources, and optionally its manual entries. The rule itself is left as it is: attach the template where you want it. |
| **Unpack here** | a template row's **⋯** | Replaces this rule's (or parent template's) reference to the template with the template's sources. The template stays for its other users. |
| **Unpack everywhere and delete** | the template page's **⋯**, or a refused **Delete** | Unpacks the template into every rule and template that uses it, then deletes it. |

- **Copying is a union.** Nothing is removed from the target: what it already
  holds stays, and a source it already has is reported as already there. An FQDN
  it already has gains the [IPv6 network](#the-ipv6-network-behind-an-fqdn) if
  it is on in the source, and is reported as added. The source rule is read,
  never changed.
- **Pick what to copy.** The preview of *Add sources from another rule* lists
  that rule's sources with a box each, all ticked; untick what you do not
  want, and the preview and the button (*Add 2 sources*) follow. A source the
  target already has is listed as already here, with no box. The same goes for
  *Add another rule's manual entries as statics*, entry by entry. **Review
  again** after a refused confirmation keeps your ticks. While a copy is being
  confirmed, the rule picker and the boxes are frozen.
- **The target's note wins.** When an FQDN or a static is already in the
  target with a different note, the target keeps its note; the preview names the note that
  was dropped.
- **Manual entries** are only those without the plugin's marker. Each becomes a
  static whose note is Zoraxy's comment, unescaped (`Mario &amp; Co` becomes
  `Mario & Co`), cut to 200 characters (the preview says which were shortened).
  An entry is skipped, with its reason in the preview, when it is
  - a wildcard or anything else that is not an address or CIDR;
  - a bare IPv6 address: Zoraxy matches it against nobody on the source rule,
    so copying it would authorise what was never authorised — add it by hand
    if you mean it;
  - wider than /8 (IPv4) or /32 (IPv6);
  - in the never-authorise list (`unroutable_cidrs`).

  When one address is stored in Zoraxy in two spellings (`10.20.0.4` and
  `10.20.0.4/32`) with different comments, it becomes one static, and the
  note kept is always the same one: the plugin orders the entries before
  converting them, so the order Zoraxy lists them in does not matter.
- **Copied manual entries become the plugin's.** On the target they are
  statics like any other: the plugin writes them to Zoraxy under the
  `fqdn-sync:static` marker, and their note lives in the plugin's
  configuration, not in Zoraxy's comment. Edit them in the plugin from then on.
- **Save as template refuses a rule with nothing to save**: no FQDN, provider,
  static or template reference of its own, and, when its manual entries are
  included, none of them convertible — a rule whose every manual entry is
  skipped is refused too, rather than saved as an empty template.
- **Manual entries are read when you preview**, and the confirmation is bound
  to them as well as to the configuration's revision: if an entry of the
  source rule changes in Zoraxy in between, the change is refused with *the
  source rule's entries changed since the preview — review it again*.
- **Unpacking changes no whitelist.** The sources move as they are, statics
  included, and the rule wants exactly the addresses it wanted before: the
  preview says that nothing changes in Zoraxy, and the next cycle adds and removes
  nothing. Entries keep their markers, since a marker names the source
  (`fqdn-sync:static`, `fqdn-sync:<fqdn>`), never the template it came through.

## Export and import

The panel's **Import / export** page saves the plugin's configuration as a
JSON file and merges such a file back, here or on another instance. A rule's
**⋯** and a template's **⋯** export just that rule or template.

**What the file holds.** The plugin's configuration, nothing else:

| Export | Holds |
|---|---|
| **Download configuration** | the global settings, every template, every configured rule |
| **Templates only** | every template |
| **A template's ⋯** | that template and every template it uses |
| **One rule…**, or **a rule's ⋯** | that rule's sources and every template it uses |

A rule is stored with its sources (FQDNs, providers, statics, template
references) and, as a label only, the name Zoraxy gave it at export time.
**Not in the file:** Zoraxy's whitelists, manual entries, resolved addresses,
access rules themselves, and anything of Zoraxy's own. Templates keep the ids
they have here, so an import can recognise them; the filename says what was exported and when
(`fqdn-sync-<scope>-<name>-YYYY-MM-DD-HHMM.json`).

**Importing is a merge, never a replace**, and it is always previewed: choose
a file, choose what to import, review, then **Import**. Nothing is saved
before you confirm, and no source already here is removed. A rule is imported
one at a time, onto a rule you choose: restoring a full export takes the
templates and settings once, then one import per rule. To copy a whole
installation, copy `config.json` instead.

- **Templates** are matched by id. The same id with the same content (name and
  the four source lists, in any order) is *identical* and nothing happens. A
  new id is *added*. An id in the plugin's own shape (`t_` and ten characters
  among `a`–`z` and `2`–`7`) is kept; any other, from a hand-written file, is mapped to one in
  that shape, always the same for the same id, so importing the file again
  still finds it and stays *identical*.
- **The copy-on-conflict rule.** The same id with different content never
  overwrites the template here: the file's version comes in as a copy with a
  new id, named `<name> (imported)` (then `(imported 2)`, …). The id the review
  shows is the one saved. A new template
  whose name is taken gets the same suffix. References inside the imported
  templates follow the copies. Importing the same file again reuses that copy
  rather than making another, so a second import is *identical* everywhere.
- **One rule** from the file goes onto a rule **you choose** here — never
  matched by id or name. The templates it uses come with it, merged as above;
  then its own sources are added to the target by union, as in *Add sources
  from another rule*: the target keeps what it has, and its note wins when an
  FQDN or a static is on both sides with different notes. The review shows the rule's
  sources in three columns: only in the file (added), only here (kept), in
  both. Above them, *Sources of the rule* lists the file rule's own FQDNs,
  providers and statics with a box each, all ticked: untick one and it is
  left out, and the review is previewed again before **Import** is enabled.
  The templates the rule uses always come.
- **Global settings are imported only when you tick *Also import global
  settings***, and only from a full export (*Download configuration*). The
  review lists each one as current → file. They include the never-authorise
  list (`unroutable_cidrs`), which decides what can ever be authorised: read
  it before ticking. A setting the file does not carry is left as it is; a list
  it carries empty is emptied, and the review says so first when that is the
  never-authorise list.
- **Invalid values are skipped, not fatal**: an FQDN, provider, static, note or
  template name the panel itself would refuse, or a reference to a template
  neither in the file nor here, is listed with its reason and the rest is
  imported. Statics are checked against the never-authorise list **here**, not
  the file's. Notes longer than 200 characters are cut, and listed.
- **Refused outright**, with nothing previewed: a file over **1 MiB** (the
  panel refuses it before reading it; an export is a few kilobytes), a file
  with more than **500 templates** or more than **500 rules**, a file that is
  not JSON or not an export of this plugin, an unknown format version,
  one written by a newer version of the plugin, and a file whose templates
  refer to each other in a cycle.
- **Bound to what you reviewed.** Import carries the preview's revision, a
  hash of the exact file previewed and a hash of the choices it was taken
  with (scope, source rule, target, settings, what was ticked), and nothing is
  saved if any of them moved in between. A configuration changed meanwhile
  (another tab, another operator) answers *the configuration changed since the
  preview — review it again*; a different file answers *the file changed since
  the preview — review it again*; other choices *the choices changed since the
  preview — review it again*.

The download is started through Zoraxy's own page, since its plugin frame
blocks downloads. The panel asks first whether the export would be given: a
refused one (a rule or template that no longer exists, after another tab
changed the configuration) is said in the panel with the reason, and nothing
is downloaded.

## The rule view

Each rule's page in the panel has an **Effective whitelist** tab: a read-only
list of every IP entry on the Zoraxy access rule, the plugin's and the
administrator's, with who owns each and what the plugin makes of it. Filters
show all of them, only those **to review** (tinted amber: the notes below that
ask for a look), only the plugin's (**Managed**) or only the administrator's
(**Manual**); the tab counts every entry, as the rule list does, and in amber
those to review. The rule's
countries are listed above the entries, under **Also allowed**, each with its
flag, code, name and comment, and so is the local network when Zoraxy's "Enable
LAN and Loopback" is on: whoever connects from there gets in without an entry,
so removing an entry does not keep them out. The rule list shows the same after
each name: the flags (two and `+N` from four countries on) and a network icon. The plugin
does not manage them; the panel reads them again from Zoraxy, at the latest after
the next cycle. The entries
are always listed; the notes that compare them with what the plugin wants come
from the last cycle, and when there is none to compare with a line above the
table says why: no cycle has run yet since the plugin started, the plugin has
no FQDN, provider or static on this rule, or the last cycle could not read the rule's
whitelist. If the view itself cannot read the rule it says so rather than
showing an empty list. An empty table would read as "nothing is whitelisted".

The notes on an entry:

| Note | Meaning | What to do |
|---|---|---|
| also added by hand (wanted by …) | An entry added by an administrator holds an address or range the plugin also wants (a "manual duplicate"). Usually it is the only entry for that address: the plugin does not add its own beside an entry that already authorises it. | Nothing needs fixing. Removing the name, provider or static from the plugin will not revoke the address, because the manual entry is what authorises it. Delete the manual one if that is not what you want; the plugin then adds its own on the next cycle. |
| deleted outside the plugin and restored on … | A managed entry was removed in Zoraxy and the plugin put it back on the next cycle (shown for 24 hours, and not across a restart). | If you wanted it gone, remove the FQDN, provider or static from the plugin. |
| already covered by | The entry lies inside a wider range that is also on the rule. | Informational. The narrower entry is redundant, not wrong. |
| no longer wanted, being removed | The plugin owns the entry but no longer wants it (the name stopped resolving to it, the range was withdrawn or blocked). | Nothing; it goes on the cycle. |
| not wanted by what this version can read, removal suspended | The same, on a configuration written by a newer version: removals are suspended (see below), so the entry stays. | Reinstall the newer version, or nothing. |
| not wanted, removal suspended until the unreadable static is fixed | The same, on a rule with a static that cannot be read: the rule's removals are suspended (see [Static addresses](#static-addresses)), so the entry stays. A line above the table says so. | Fix or remove the static the rule's table marks "cannot be read"; the entry goes on the next cycle. |
| Zoraxy does not match a bare IPv6 address, it needs … | An entry added by hand holds an IPv6 address without a prefix length. Zoraxy matches an entry either as four dotted IPv4 octets or as a CIDR, so this one authorises nothing. If the plugin wants the address it adds its own CIDR beside it. | Replace it with the CIDR shown (the `/128` of the address), or delete it. |
| not analysed | The entry is neither an address nor a CIDR, typically a Zoraxy wildcard such as `192.168.1.*`. It is listed but not compared with anything. | Nothing; waiting does not change it. |

## Managed entries are edited in the plugin, not in Zoraxy

Entries whose comment starts with `fqdn-sync:` belong to the plugin, and
the plugin converges them to what is configured on every cycle. Changing one in
Zoraxy's Access Rules panel is not an edit, it is a disagreement the plugin
resolves, usually by undoing it. What happens, with FQDN, provider and static
entries alike:

| What you do in Zoraxy | What happens |
|---|---|
| Delete a managed entry | It is restored within one interval and the view notes "restored". |
| Delete it and add a different IP | The old entry comes back and the new one is yours: both stay authorised. |
| Add the same address again, written the same way, with another comment | Zoraxy keeps one entry per address string and overwrites its comment, so the managed entry itself becomes a manual one ("manual duplicate"). The address stays authorised, but the plugin no longer owns it: removing the FQDN, provider or static will not revoke it. |
| Add the same address in another form (`1.2.3.4` beside `1.2.3.4/32`) | These are two different keys, so both stay, and yours is marked "manual duplicate". A bare IPv6 address is the exception: it authorises nothing, so it is marked as needing its `/128` instead. |
| Add an entry whose comment starts with `fqdn-sync:` | The plugin treats it as its own and removes it on the next cycle if it does not want it. Never write that prefix by hand. |

To change what is authorised, change the FQDNs, providers or statics of the rule
in the plugin's panel.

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

Upgrade the plugin again to leave this state, or go back properly, as below.

## Going back to an older version

When this version is about to save a `config.json` of an older format, it first
copies the file, unchanged, to `config.json.schema-<n>.bak` beside it (`<n>` is
the old format's number: 1 for a file with no `schema`). If the copy cannot be
written, the save is refused and nothing changes. Upgrading alone rewrites
nothing: the copy appears with the first change you save.

To go back:

1. Stop Zoraxy.
2. In the plugin's folder, replace the binary with the older version's, and
   replace `config.json` with the backup that version can read (`schema-1` for
   v1.2.1).
3. Start Zoraxy.

Restore the two together. With this version's `config.json`, v1.2.1 stops at
startup if any rule lists an FQDN; if none does, it starts, ignores statics and
templates, and revokes their entries.

**What it costs.** Every change you made since the backup is lost. And v1.2.1
revokes every entry marked `fqdn-sync:` that its own configuration does not
want: statics, whatever a template brought, and also entries you had added by
hand and then **adopted** in this version. Release those first (see
[Adoption and release](#adoption-and-release)), while this version is still
running, or add them again by hand afterwards.

It also works the other way: a rule the backup does not list is not managed any
more, so v1.2.1 leaves whatever this version wrote there **authorised**, with
nothing to revoke it. Before going back, remove the sources of every rule you
configured since the upgrade and wait for a cycle, or delete its `fqdn-sync:`
entries in Zoraxy afterwards.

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

Repeat with `v3.3.6-rc1` for the second. `e2e/upgrade.test.js` builds
the plugin as released at `v1.2.1` itself, from the tag (`git archive`), so the
clone needs its tags. Remove a worktree with
`git -C <zoraxy checkout> worktree remove <dir>/zoraxy-v3.3.5` when you are done.

Without `ZORAXY_BIN` every test is skipped and the run exits 0. Each run works
in its own Zoraxy directory under `$TMPDIR/fqdn-sync-e2e/` and deletes it when
it exits, after stopping Zoraxy and every plugin process Zoraxy started: also
when a test fails, setup throws or the run is interrupted. A failed run keeps
only its Zoraxy log, as `<run>.zoraxy.log` beside the directories;
`FQDN_E2E_KEEP=1` keeps the whole directory. A run killed outright (SIGKILL)
cannot clean up: the next run removes its directory and stops what it left
running. `e2e/harness.test.js` checks all of this. Finding a leftover process
by its working directory reads `/proc`, so it works on Linux only: elsewhere
the cleanup relies on the process-group kill alone, and the cases of
`e2e/harness.test.js` that read `/proc` are skipped with a message.

CI runs `go vet`, `go test` and the introspect check alone: the end-to-end
suite above and the browser suite below are run by hand before a release.

The panel has a browser suite of its own, `e2e/panel/`: the real `www/` in a
frame like Zoraxy's, against a stub of the plugin's API, at 400, 700 and
1200 px in both themes. It needs no Zoraxy binary and no network, only
Playwright with its Chromium and the web assets of a Zoraxy source tree:

```sh
npx -y playwright install chromium
ZORAXY_WEB=<dir>/zoraxy-v3.3.5/src/web npx -y -p playwright node --test e2e/panel/panel.test.js
```

Without either it is skipped with a message that says what is missing. The
stub's answers, `e2e/panel/fixtures.json`, are recorded from the real plugin
in a real Zoraxy: after a change to the API, record them again with
`ZORAXY_BIN=<zoraxy> node e2e/panel/capture.js`.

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
