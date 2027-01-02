# CSF Auto-Group

**A WHM plugin for ConfigServer Security & Firewall (CSF)** that turns a
scatter of single-IP bans into subnet bans, and gives you one page to see
what your firewall is dealing with and act on it.

Most floods come from the same neighbourhood. When 3–5 already-banned IPs pile
up in a single `/24`, the rest of that range is almost always the same offender
still coming. CSF Auto-Group bans the **whole `/24`** (the single bans inside
stay), so the violation is blocked before you have to touch anything. A range
that comes back is escalated to a **permanent** ban. Wider ranges are flagged
for review by default: first the range the owner announces (`/17`–`/23`), and
the `/16` only when the bans spread over more than one of those ranges. Each of
these levels can be switched to automatic bans in *Settings → Ban rules*.

![Overview page in WHM](docs/overview.png)

- **Automatic** — a cron job does the grouping every few minutes; the plugin is
  where you watch it and step in.
- **Who is it?** — every block and IP comes with its owner (ASN, organisation,
  country) and hostname, in the page and in notification emails.
- **Safe by default** — never bans a range when the ban would cut off an
  address CSF allows, and every manual action asks for confirmation.
- **Email and Slack** — one HTML email per run with everything it did (block
  bans, suspicious networks, skips, limit and firewall alerts), plus Slack
  messages. Both addresses come from WHM; nothing arrives twice.
- **Watches the firewall itself** — shows whether CSF and LFD are working and
  alerts you if one of them stops.
- **English / Türkçe** — the plugin, logs and emails.
- **Works on phones** — the page adapts to small screens.

[Changelog](CHANGELOG.md) · [roadmap](ROADMAP.md) · root-only WHM plugin on cPanel servers. On servers without
cPanel the same engine runs from cron and the command line
([details](#without-cpanel)).

**Terms used everywhere** (plugin, emails, log): a *single* is one banned IP, a
*block* is a `/24` (banned automatically), an *announced range* is the `/17`–`/23`
its owner announces on the internet, a *network* is a `/16` (ranges and networks
are only flagged as *suspicious* by default; you can ban them by hand or switch their level to automatic bans), a *provider* is an ASN.

---

## ⚠️ Read this first

CSF Auto-Group **modifies your firewall**: it bans entire `/24` subnets (256
addresses). A threshold that's too low, or a legitimate visitor whose IP falls in
a banned `/24`, can lock people out.

- **Allow list your own IPs** in `/etc/csf/csf.allow` (CSF allow overrides deny).
  A `/24` whose ban would cut off an allowed address is never banned; see
  [Allow lists](#allow-lists).
- **Start with high thresholds** and watch the page (or
  `/var/log/csf_autogroup.log`) for a few days before trusting it. *Try before
  saving* in the Settings tab shows what new thresholds would do.
- Announced ranges and `/16`s only warn by default; automatic bans for them
  are an option, switched on per level in *Settings → Ban rules*.
- **Every `csf -r` leaves a short gap.** While CSF reloads, it flushes its
  rules and rebuilds them; for a few seconds no ban works (more with large
  country / provider lists). This is CSF's behaviour, whoever runs the reload
  (CSF's own UI, a cPanel update, a script). The plugin avoids it where it can:
  the daily update of the allowed services is applied to CSF's allow set
  directly, without a reload. Partial bans and removing a permanent ban
  still need `csf -r`; their windows say so.

## Install

```bash
git clone https://github.com/ayzeta/csf-autogroup.git
cd csf-autogroup
sudo bash install.sh
```

The installer asks for the language (`en`/`tr`), notification email (`whm` = the
contact address set in WHM, the default) and cron interval,
writes `config.env`, installs the root cron job and, on cPanel, the plugin under
**WHM → Plugins → CSF Auto-Group**. Re-run it any time.

It also installs a short command, `csf-autogroup`, for the usual jobs:

```bash
csf-autogroup update        # pull from GitHub if it is ahead, then reinstall
csf-autogroup check         # only tell whether an update is available
csf-autogroup reinstall     # reinstall the current version
csf-autogroup status        # current state (same data as the plugin page)
csf-autogroup lookup 1.2.3.4
csf-autogroup run           # one run now (dry-run: one that changes nothing)
csf-autogroup log           # follow the log
csf-autogroup version
csf-autogroup help          # everything below
```

Every other engine option works as a word, with its arguments passed on:
`csf-autogroup status --json`, `csf-autogroup dry-run --set RULE_B24_PERM_N=4`,
`csf-autogroup action ban1 1.2.3.4 --ttl 3600`, `csf-autogroup action unban 1.2.3.0/24`,
`csf-autogroup config get`, `csf-autogroup events latest`, `csf-autogroup digest --send`.
An unknown word does nothing and lists the supported options.

It lives in `/usr/sbin`, next to CSF's own `csf`, so `sudo csf-autogroup …`
works too.

Exit codes are the same for the engine, the short command and the tools in
`tools/`: 0 done · 1 failed · 2 wrong usage or input · 3 busy (another run
holds the lock; a skipped cron run still exits 0) · 4 needs confirmation
(`--force`) · 10 update available (`check`). Every tool answers `--help`.

Only `root` and WHM accounts with the `all` privilege can open the plugin.
Resellers can't.

## Updating

When GitHub has a newer version, the plugin shows a banner: **Update** runs
`update.sh` and **Reload page** loads the new version. The page checks on its
own every half hour while it is open; opening **Settings → Server** asks
GitHub again if the last answer is older than two minutes, and **Check for
updates** asks right away. The weekly summary email also mentions a new
version. From SSH:

```bash
sudo csf-autogroup update
```

(`sudo bash update.sh` in the repository does the same.) It pulls **only if GitHub is ahead**, then reinstalls with your saved
settings, with no prompts. `config.env` is left untouched.

## The plugin

![The plugin on a phone](docs/mobile.png)

### Overview

- **Status** — whether protection is running, when the last run was and how long
  it took, a countdown to the next run and the durations of the last 36 runs
  (a run's tooltip names what made it longer: lists refreshed, the Imunify360 list fetched, `csf -r`, lfd
  restarted, and the steps that took longer than two seconds), plus three markers: **CSF** (rules loaded, not disabled, not in testing mode),
  **LFD** (running) and **Cron** (runs on time), and one more marker for every
  problem that is going on (see [Problems](#problems)). Turns dark orange (serious) when
  any of them has a serious problem. Coming back to a tab that was hidden for a while, the run times
  show *updating…* until the new status arrives, never the old numbers.
- **Summary cards** — active block bans, items to review, and how full CSF's
  permanent and temp lists are. The ban and list cards show their change over the
  chosen period (the list cards once there is a run record from the start of the
  period); the review card says in words how many items were flagged in it.
  One selector above the cards (7 or 30 days) sets the cards and the chart.
  The number in a list card jumps to that list.
- **Activity** — a daily chart of block bans, blocks made permanent, temp block
  bans, suspicious networks and allow list skips, for the chosen period. Hover a day
  for its breakdown; click a total to open History filtered to that kind and period.
- **Provider card** — every AS badge opens it, with the same sections as
  the IP and range cards: **Now** (provider ban state and its rule), **History**
  (violations, offending IPs) and **Measure impact**.
- **Colors** — colour is used for two things only, the same everywhere (badges,
  icons, chart, emails). The *state* of an address: red filled = blocked
  (permanent or temporary; red only ever means blocked), red outline = partly
  blocked, green = allowed, plain = not banned. The *importance* of a finding,
  detection or health state: green = fine (protection running, nothing to
  review, safe to ban), amber = attention, dark orange filled = serious.
  Changes in the summary boxes (▲ / ▼) carry no colour.
  Actions (ban, remove, allow, mute, settings) and routine events carry no
  colour; indigo marks only things to click. *Terms* has a *Colours* section.
- **Needs review** — suspicious ranges, suspicious networks and allow-list-skipped blocks and ranges from the review
  period (*Days kept in the list*, `REVIEW_DAYS`, default 7 days), as a table: why it was flagged (how many IPs hit which services),
  owner, when, and the narrowest ban that would do. Like *Active bans*, the column headers sort it (repeating rows first by default),
  chips filter by finding (the History filter names) and a list longer than one page gets a search box; *Muted* and *Manual
  allows* sort and search the same way. Clicking the IP count lists
  every IP's hostname, owner and ban reason, with what it tried in the review
  period when the logs show it: mail accounts, SSH users, FTP accounts,
  cPanel / WHM / Webmail logins, web password users, and the sites and
  addresses ModSecurity blocked (for a ModSecurity ban, only that rule's).
  Only the lines lfd itself counts are read, from the log files set in
  `csf.conf`. An lfd repeat ban (PERMBLOCK) says why it became
  permanent — how many temp bans in what time — and the service of the earlier
  temp ban when the ban history still has it (or the trigger on the PERMBLOCK line). A range whose violations a provider ban
  or rented-server list already closes is left out. A network flagged on 3 or
  more separate days is marked *repeating* and moves to the top.
  It also lists offending IPs lfd can not stop, read from the lfd logs of the review
  period (*Days kept in the list*, default 7 days): an address in `csf.allow` is still banned by lfd (with CSF's default
  `IGNORE_ALLOW = "0"`) but the ban does not work (*Ban not working*; the same when
  the allow came after the ban); with `IGNORE_ALLOW = "1"` lfd does not ban it
  (*lfd ignored*); in `csf.ignore` / `csf.rignore` (or `GLOBAL_IGNORE`, `CC_IGNORE`,
  `RELAYHOSTS`) lfd does not ban it either (*Ignored*; `csf -d` refuses only
  addresses in `csf.ignore`, and a ban on the block cuts it). An advanced allow line (`tcp|in|d=22|s=…`) opens one
  direction only. A permanent ban blocks both directions (unless
  `LF_BLOCKINONLY = "1"`), and so do lfd's temp bans unless `LF_SELECT` is on and `LF_TRIGGER` is off,
  so the replies are dropped and the ban still works. The exceptions are a
  matching line for the other direction (`tcp|out|s=22|d=…`) and a ban that
  blocks incoming traffic only. Each row names the allow or ignore entry behind it,
  with the comment you wrote on that line (`1.2.3.4 # office`); an ignore that
  lfd took from `CC_IGNORE`, `RELAYHOSTS` or a reverse-DNS match in
  `csf.rignore` is traced the way lfd traces it. Failed logins coming from the
  server's own address (lfd never bans those) show as *Server's IP*, with
  the accounts tried from inside the server (mail, SSH, FTP, cPanel…) when the
  logs show them. *Flagged* on these rows is the first record in the
  review window; the note carries the last record and its time. Several
  offending IPs from one allow entry, block or network are grouped like normal bans.
  A ban on an address allowed on all ports does not work (CSF applies allows
  first, and `csf -td` writes temp bans without checking them), so it is not
  counted anywhere: not toward block or network thresholds, the threshold
  preview in Settings, or the IP card's distance to the threshold.
  A partial ban whose open services keep being hit shows as *Open service*
  (counting the IPs that hit the open services after the ban, within the review period).
  An IP that lfd banned for a service a ban already closes (a range ban, a
  partial ban, a provider or country ban, a rented-server list) shows as
  *Violation under a ban*: one row per range for range bans, one row per IP
  for the wider ones, naming the ban that closes the service and since when.
  It also names the cause when one is found: CSF was reloaded within lfd's
  counting window (`LF_INTERVAL`) before the ban, by the plugin or by hand
  (`csf -r`, `csf -ra`; the firewall is open for a few seconds while it
  reloads, and the rented-server rule cuts new connections only, so a
  connection opened meanwhile stays up). For a web ban (ModSecurity) the plugin
  also measures who brought the requests to the server, from the lines of lfd's
  counting window before the ban: the web server's error log (`MODSEC_LOG`;
  LiteSpeed writes `[CLIENT:port#vhost]` for a direct connection and
  `[CONNECTING:port>CLIENT#vhost]` when another address brought the request;
  Apache writes port `0` in `[client ADDRESS:0]` when mod_remoteip took the
  address from a header, and `[peer …]` when `%{c}a` is in `ErrorLogFormat`) and
  the Imunify360 WebShield access log (`WEBSHIELD_LOG`, default
  `/var/log/imunify360-webshield/access.log`; `PEER:` is the connecting
  address, needed when the connecting address in the error log is WebShield
  itself). A single direct line counts as direct. The row names the intermediary
  (by the allowed service's name when it is in an allowed-service list, e.g.
  "QUIC.cloud (address)"), or says who brought the request could not be measured
  and which sources were looked at. Whether the site the IP hit is behind a CDN
  is shown as information only. The same holds for IPv6 addresses (Apache
  writes the client as `ADDRESS:port`; the port is dropped the way lfd drops it,
  `LF_APACHE_ERRPORT`).
  An intermediary counts only when it is known: its address is on the server's
  allow list (an allowed service, `csf.allow` or a file it includes, `csf.ignore`,
  a temporary allow, the Imunify360 allow list) or Apache wrote port `0`
  (mod_remoteip takes the address from a header only for the proxies trusted in
  its own settings). An IP whose request was brought by an address not on the
  allow list is reported as a violation under a ban, with a line naming that
  address: either someone connects directly and writes the client address header
  themselves, or the intermediary in use has not been added to the allowed
  services. Several addresses of the same allowed service are written once with
  its name, e.g. "QUIC.cloud (address, address)".
  When a known intermediary (a CDN or another proxy) brought the requests of every
  new IP of such a record and none of them was banned while CSF was reloading,
  the record shows as *Behind a CDN* instead (its own finding name, filter and
  amber badge): the ban cannot cut those requests, so it is not a leak, it is
  not sent by email or Slack and the weekly summary does not count it; History
  and *Needs review* still keep it. In a mixed record the email and Slack list
  and count only the IPs not brought by an intermediary, with one line for the
  others.
  Every row says the latest date it drops off the list by itself if nothing new comes:
  the review period (*Days kept in the list*, default 7 days) after its last attempt,
  warning or violation. Rows are re-checked against today's data and drop earlier
  when they no longer apply. To silence a row before that, use Mute.
- **Active bans** — every range ban in CSF (`csf.deny` and the temp list),
  and the single-IP bans set from the panel (lfd's single bans are not
  listed; they show on the IP card): a sortable, paged table with
  each entry's owner, searchable by CIDR, AS number or organisation. Filters
  show their counts (*Single IP* shows the single-IP bans). Range bans the
  plugin did not add (by hand or by another tool) show as *external*
  with their line note, are counted under *Do not delete* when the
  line says so, and can be removed from **⋯**; the plugin does not change
  them otherwise. When a rented-server list or a provider ban
  covers the whole range but closes only some ports (for example only Web),
  the row says so: removing the ban would open the other ports.
  Watched blocks that reached the temp threshold again are tagged *made
  permanent*; temp block bans show their time left. **⋯ → IPs** lists the IPs
  and ban reasons behind any block (from the event log). The
  *Old* filter lists automatic block bans older than the old-block limit (default 365
  days), except ones marked `do not delete` and ones still being tried, with a button
  to remove them all.
- **Watched** — `/24`s that got a temp block ban, or whose permanent ban was removed
  outside the plugin (CSF's list limit, by hand). If, within the watch period,
  as many of its IPs as the temp threshold are temp-banned at the same time (temp
  bans that come and go one by one do not add up), or the block's permanent
  singles reach the block threshold, it becomes permanent + `do not delete`. Sorted by days left (any column
  header sorts it; a list longer than one page also gets a search box); **⋯ → IPs** shows the IPs
  and reasons behind the temp block ban.
- **History** (its own tab) — every ban, promotion, skip, warning and manual
  action, and once a day the findings in Needs review that are otherwise
  recomputed from the logs (violations from allowed IPs, open services,
  violations under a ban), so
  they stay after the review row is gone; back to the start of the event log:
  paged like the other lists (20 per page by default); the last page's **›** loads older entries
  from the event log. The search box searches the whole event log on the
  server, not only the entries already loaded: an address, a range, an AS
  number or an owner's name. An IP also finds the range bans that contain
  it (`1.2.3.4` finds the ban of `1.2.3.0/24`), and a range finds the
  events of the addresses inside it. Work from before the event log existed is
  filled in from the log. Click an address to open its IP card, or a range
  (/16, /24) to open its range card: whether the range itself is banned, which
  services hit are still open for it, and every IP in it with its state now; a
  range that is not banned also shows its count against each enabled rule path.
  Settings changes are listed under Settings → Settings history.
- **Suggestions where decisions are made** — the ban window suggests a partial
  ban when violations hit only one or two services; the remove window shows when
  and why the ban was added (and, for partial bans, violations on other services
  since then); the IP card has three parts: *This IP* (result, its own ban,
  allow list, ban history and what the address tried in each service,
  *Attempts*, and **Measure impact**: the last 24 hours of web requests, mail
  and logins from this address, as for a provider; if the address is banned it shows whether
  requests still got through after the ban; the range card has the same
  section), *Wider levels* (one row each for the block, announced range,
  network, country, provider and rented-server list, with its state, how far it
  is from its threshold and its ban button) and *Who*;
  changing a threshold shows its effect on the current entries; suspicious
  networks show the services hit.
- **One answer for "is this address blocked now"** — the IP card (including its
  block, announced range and network rows), the range card, the lists, the
  History menus, **Measure impact** and the rented-list / provider details all read the
  same state record, computed in one place in the engine from everything that
  can block or allow an address: `csf.deny` (single IPs, ranges, port lines),
  `csf.tempban` (a line with ports is a partial ban), country bans
  (`CC_DENY` blocks everything, `CC_DENY_PORTS` only its ports), provider bans
  and rented-server lists with their rule, CSF blocklists, the allow lists (an allow comes before
  any ban, so an allowed and banned address is *allowed* and the ban is shown as
  not working), watched blocks and muting. Imunify360 is read from the rules it
  has actually installed, not from its settings, so every way of running it
  alongside CSF is covered. Its chains are found in the firewall's filter table
  by name, not by a fixed list: every chain whose name contains `imunify` (any
  case), reached from `INPUT` directly or through another chain. A rule with a
  condition that does not depend on the address (a packet mark, connection state,
  an interface, a destination) is not taken as a decision for the address. If
  Imunify360 is installed but no such chain is found (renamed chains, nftables
  backend), this is reported as a problem instead of showing no Imunify360 rule.
  Within its rules: an address in a set whose rule returns to CSF is
  neither allowed nor blocked, an accept for all ports is an allow, a drop is a
  block, and accepting only the WebShield ports before a drop (grey list,
  CAPTCHA) is a partial block — the address can only reach the verification
  page. A drop for all TCP (or all UDP) traffic of the address, without ports,
  is a partial block of that protocol; an accept of that kind is not an allow.
- **History actions** — every row has a **⋯** menu with what can be done with
  that item *now* (ban, change, remove, mute, show in Overview, IP card), and
  the newest row of each item has a **Now** field right after the event
  name with the item's state today: *banned*, *partially banned*,
  *allowed*, *inside the … ban* or *not banned* (plus *watched* or
  *muted*). Needs review has the same **Now** column next to its
  **Finding** column, so a finding and the item's current protection are
  never mixed up.
- **Look up an IP** — hostname (forward-confirmed), owner, announced prefix,
  registry, and **every** level at which CSF blocks it: the single ban, the
  covering `/24`, `/16` or other range (with its state, date and main ban
  reason), port-limited `csf.deny` rules for that address, the country ban (`CC_DENY` /
  `CC_DENY_PORTS`) when its country is listed there and the provider ban with its rule. Also which list
  allow lists it (port-only `csf.allow` rules are shown with their ports), with
  links to bgp.he.net and AbuseIPDB, and buttons to ban its `/24` or `/16`.
  An IPv6 address opens a shorter card: its state in the CSF files (own deny and
  temporary lines, allow entry, `csf.ignore`), whether a ban covers its `/64`,
  `/56` or `/48`, and its ban history. A single IPv6 address can be banned
  (permanently or for a set time, every port), unbanned, allowed and un-allowed
  from that card while CSF's `IPV6` setting is on. The card's `/64` (block),
  `/56` (site) and `/48` (network) rows can ban that range the same way
  (permanently or for a set time, every port), remove its own ban or make its
  temporary ban permanent. A range that holds one of this server's IPv6
  addresses cannot be banned; a range that overlaps an allow entry asks for an
  extra confirmation (the allowed addresses keep passing). A range ban also cuts
  the connections this server opens to that range; single-address bans inside it
  stay in place. When the downloaded network data has an IPv6 file and the
  address's `/48` lies in an announced prefix wider than `/48`, the card also has
  an *Announced range* row (the plain-text `--lookup` prints it too); that row
  can be muted and its own ban removed, but it is not banned by hand (like the
  announced range's own card). The `/64`, `/56`, `/48` and announced range rows
  also show the IPv6 rule's count and, when the block is watched, its watch (see
  [How grouping works](#how-grouping-works)); an address or range can be muted
  from its card. Owner, bans by service and allows for an IPv6 range are IPv4
  only so far. When a rented-server list or a provider rule covers an IPv6
  address or range (the rules apply to IPv6 too, see Rented-server lists), the
  card shows it in the same rows as the IPv4 card, with its rule.
  IPv6 lines of the CSF files appear in the overview's lists by the same rule
  as IPv4 lines: *Active bans* shows every IPv6 range ban (permanent, temporary,
  by port) and the single IPv6 addresses banned from the panel, with their
  state now and the line's comment (lfd's own single-address bans are not
  listed; they show on the address card); *Manual allows* shows the IPv6
  allows given from the panel. A banned single address or range can be unbanned
  or made permanent from its row (each layer on its own row when a range has a
  permanent and a temporary ban), an allow removed; a temporary ban or allow
  gets a new duration with *Change duration* (from the row, the address card or
  the range's row on the card; the port, direction and note stay). An IPv6
  range (typed into *IP lookup* as `2001:db8::/48`, or clicked anywhere it is
  shown) opens its own card: the range's own ban lines with their actions, the
  wider lines covering it, and the records inside it (single addresses and
  narrower ranges, bans and allows; each opens its own card). `/128` opens the
  address card. IPv6 rows have no owner or singles count. `csf.ignore`
  lines and lines from files included into `csf.allow` are not listed (as with
  IPv4); the address card shows them. The status output carries at most 500
  IPv6 lines; past that, *Active bans* says how many are shown out of the total.
  In *History*, IPv6 rows show their state now and offer the actions that apply
  to it, like IPv4 rows. While CSF's `IPV6` setting is off, CSF does not
  turn the IPv6 lines of csf.deny and csf.allow into rules: those lines are left
  out of the lists, and the address card says so and does not count such a line
  as a ban or an allow.
  Recently viewed IPs stay one click away. A range (`1.2.3.0/24`) opens the
  range card instead: the result and every action (ban, narrower range,
  remove, mute) at the top, then one table of the IPs in the range (current
  singles, temp bans, offenders, and the IPs a ban or watch rests on) with
  their state now (permanent, temp with time left, not banned) and reason.
- **Inside a wider ban** — a block inside a banned `/16` (or any wider range) is
  tagged *inside /16* in Active bans and Watched, and listed under
  *Bans no longer needed* in the Providers tab.
- **Ban announced range** — the IP card offers to ban the range the IP's owner
  announces, from /8 to /23 (a /16 is the network ban). Between /17 and /23 it
  is narrower than the /16 and the card shows how far it is from the
  suspicious-range threshold; wider than /16 it covers several networks of
  the same owner and is still narrower than a provider ban. Suspicious-range
  warnings stay at /17–/23.
- **Most blocked providers** (by ASN) — three tabs:
  - *Violations* — ranked by block bans and single bans, with each provider's most
    common ban reason, the services hit (web, mail, SSH…) with their
    counts, and when the last violation was. A provider with 5+ block bans gets a suggestion to add
    it to the provider ban. A provider partly inside a rented-server list is
    tagged with how much of it is already closed there.
  - *Added by hand* — ranges in `csf.deny` added outside CSF Auto-Group.
  - *Imunify360* (only with Imunify360) — providers in Imunify360's **own** block
    list on this server, with the block reasons. Read-only.
- **Banned providers** — its own card below: providers closed by a provider
  ban or fully covered by a rented-server list, with how they are closed and
  whether CSF has loaded their ranges; they are left out of the rankings above
  (and the weekly summary's). A provider whose rule does not close everything comes
  back to *Violations* while violations continue on services the rule leaves open.

  Each list shows 5 per page by default with the total in its header; on the
  Providers tab the ranking is 10 per page and, when longer than a page,
  searchable by AS number, name or country.

  Every long list in the panel pages the same way (**‹ ›** under the list
  with "1–10 of 43"); none of them is cut short behind a *Show more*
  button. The page bar has a *Per page* choice (5, 10, 20, 50), remembered
  per list in your browser. The default depends on where the list sits:
  full-page lists (History, settings history) 20, main-column lists 10,
  side cards 5, tables inside cards and windows 10.
- **Terms** (header button) — a short glossary of the words the panel uses
  (single, block, watched, partial, provider ban, rented-server list…).
- **Since your last visit** — what happened since you last opened the page; new
  rows carry a dot, and so does a *Needs review* row that got a new record
  (its *Flagged* time stays the first record).

### Actions

Every action asks for confirmation. Risky ones (banning a `/16`, overriding a
allow list, removing a `do not delete` block) make you type the target.

A single IP can be banned from its IP card (**Ban IP**): *Everything*, permanent
or temporary (1 hour to 7 days, both directions, CSF's temp list), or
*Selected services* (a permanent partial line). It is refused for this
server's own IP, an IP that is already banned or inside a permanent range ban,
and a allowed IP needs a confirmation. An IP with its own ban, whoever set
it, gets **Remove ban**.

An IP can also be allowed from its IP card (Allow list → **Allow…**): with no
end (a csf.allow line, with an optional note) or for 1 hour to 7 days (CSF's
temporary allows, both directions). The allow comes before every ban; the
rented-server lists and the ban guard pick it up right away. With no end, CSF
deletes the IP's permanent single ban from csf.deny (a `do not delete` line
stays but no longer works); a temporary allow leaves csf.deny alone, so that ban
works again when the allow ends. **Remove allow** deletes the IP's own csf.allow
line or temporary allow; allows from included files are removed in those files.

Range bans (`/24`, `/16`, announced range) can be temporary too (*Everything*, 1
hour to 7 days). A temporary ban does not remove what is inside the range, so the
range is back to how it was when the time is up; it is listed as a manual ban
with the time left.

Manual bans run the same allow list checks as automatic ones (for a `/16`, the
blocks inside with single bans are checked too), including Imunify360's own
whitelist. Manual `/24` and `/16` bans open the same window: it first lists what is inside
the range (CSF Auto-Group block bans, single bans, temp bans, watched blocks,
other ranges and port-limited rules) and shows any allow list overlap. Nothing
inside the range is removed: single bans, temp bans, other ranges, partial bans
and watching all stay as they are, and each keeps working on its own once the
new ban is lifted. The IPs and their ban reasons also stay with the new ban
(**⋯ → IPs**). If an *Everything except* ban sits inside the range, the
services it leaves open stay open under the new ban too (its exception lines
are in the allow list, and CSF applies allows before bans); the window says so.
A range containing one of this server's own IPs can't be banned at all.

Automatic block bans don't remove the single bans they cover either. When you
remove any range ban, the window lists the single-IP bans inside it (permanent
and temporary, `do not delete` ones excepted) and offers **Also lift the N
single bans inside** (off by default). Left unchecked, they stay banned one by
one; if the permanent ones meet the block threshold, the block is banned again
on the next run (the window says so). Bans added before 1.15.175 did remove what
they covered: for those, the window still offers **Restore** as before. A temp
block ban is lifted with `csf -tr`.

**What to block** — the same window lets you choose:

- **Everything** — the range is cut in both directions (a normal CSF ban).
- **Selected services** — only connections *from* the range to the services you
  pick are blocked (Web, SSH on this server's real SSH port, FTP, cPanel · WHM ·
  Webmail, mail sending (SMTP: the ports Exim listens on, e.g. 25, 465, 587
  and any extra port added in WHM), mail reading (IMAP, POP3: the ports
  Dovecot listens on), DNS, plus any
  other ports or ranges such as `8080, 30000-35000`; add `/udp` for UDP, e.g.
  `443/udp`, a port without a suffix is TCP). Everything else stays open, and connections from this
  server to the range are not affected. Web includes UDP 443 (HTTP/3) and DNS
  includes UDP 53. It is one `csf.deny` line (split per 15
  ports), shown as *partial* in Active bans; it doesn't cover the range, so
  nothing inside is removed and watching continues.
- **Everything except** — a full ban, but the services you pick stay open,
  including outgoing mail and outgoing web (this server calling APIs, backups or
  updates in that range). CSF checks bans before "established connection" replies,
  so each service gets a two-way allow rule in `csf.allow` (request and reply);
  for FTP the passive port range is added too (read from pure-ftpd / proftpd, or
  CSF's `TCP_IN`). The rules are marked and removed with the ban, and are never
  counted as allow list entries.

Each service button shows how many IPs of the range hit it, read from the
ban reasons LFD wrote (`(sshd)` → SSH, `(smtpauth)` / `(imapd)` → mail client,
ModSecurity and web rules → Web, port scans → "Everything" is suggested).
**Selected services** preselects only the services hit; **Everything
except** preselects nothing and warns when an service hit is kept open.
A **Blocked / Stays open** summary under the choices says in plain words what
the selection does. The window also points out services that depend on each other: mail may need DNS when
this server also hosts the DNS for its domains (other mail servers look up MX,
SPF, DKIM and DMARC records), web may need DNS for crawlers and visitors that
resolve through resolvers in that range, and cPanel addresses like
`cpanel.example.com` go through the web port. **⋯ → Change ban** reopens the
window for a CSF Auto-Group ban with its current choice: change the open
services, switch a full ban to a partial one (the entries it removed are
restored, since a partial ban doesn't cover the range) or a partial ban to a
full one.

| Button | Does |
|--------|------|
| Ban network (/16) | permanent `/16` ban, added as `do not delete`: from Needs review, **⋯** in Active bans and Watched, and the IP card |
| Ban block (/24) | permanent `/24` ban from the IP card |
| Change ban | change what a CSF Auto-Group ban blocks (everything / selected services / everything except) |
| Ban anyway | ban a allow-list-skipped `/24` (overrides the allow list) |
| Make permanent | make a temporary ban permanent right away: an automatic or manual temporary ban of any width, or a single IP's temporary ban (also lfd's); the temporary ban is lifted, the permanent one stays |
| Stop watching | forget a watched `/24` (it is then treated like any unwatched block) |
| Restart watch | start a watched `/24`'s watch period again from today (**⋯** in Watched and the IP card) |
| Remove | lift a block ban (`do not delete` blocks too; `csf.deny` is backed up first) |
| Remove old ones | on the *Old* filter: remove every block ban older than the old-block limit |
| Mute | hide an item from review for 7/30/90 days or indefinitely (its emails, Slack messages and History records stop too, also for addresses inside a muted range), from a Needs review row's **⋯** or the IP card; *Muted* and the IP card show who muted it and when; change the duration or unmute under *Muted*, unmute from the IP card too. Muting does not touch bans or lfd; "ignore" in the panel only ever means CSF's own ignore (csf.ignore, IGNORE_ALLOW) |
| IPs | a block's IPs and ban reasons, as recorded in the event log |
| Dry run | show the ban and notification decisions a run would make; changes nothing, sends nothing (list refreshes are skipped; Needs review notices are shown but not recorded) |
| Run now | run immediately instead of waiting for cron |

Manual actions are logged as `MANUAL (user): …` and appear on the History tab.

### Settings

The same settings as `config.env`, with validation, in sections ordered by
weight (general, ban rules, notifications, sources and refresh, server,
settings history); inside a section every group of settings is a card of
its own:

- **General** — running / paused, how often the cron run starts (every 5 / 10
  / 15 / 30 minutes or hourly), and the language of the log, the mails and
  the panel. More frequent runs ban a block that crosses a threshold sooner
  (at most one run later); they do not change what is counted (temp bans that
  start and end between two runs are counted on the next run). Every run, even
  a quiet one, adds a summary line to the log and a run record to History.
- **Ban rules** — one component for every level. A selector at the top picks
  the level (Block `/24` · Announced range · Network `/16` · Wide network);
  below it the same table for each: the paths a unit can be counted by are
  columns (permanent single bans, temp bans at the same time, spread-out
  temp bans, single bans of any kind), each with a line under its name that
  says what it counts, and each row
  is the same question for all of them — state
  (on / off; an off path keeps its settings), threshold, from at least how
  many sub-units, counted period, what happens when the threshold is reached
  (upper levels: report, the default, or ban automatically, temp or
  permanent), temp ban duration, watch period, what happens if it repeats
  while watched, the *kept* (`do not delete`) mark. Above the table every
  path's rule is written out in a plain sentence from the current values,
  starting with the path's name (a path that is off says what it would do),
  with unsaved changes highlighted. Values that would cancel another rule are
  refused with the reason (the "any kind" threshold below another enabled
  path's, spread-out below same-time, a temp ban longer than its watch period,
  an automatic upper-level ban from a single sub-unit, an event log kept
  shorter than the counted period); on a
  tie between paths the more specific one wins; a level with unsaved changes is marked in
  the selector; fields not used with the current choice are greyed out (on a
  phone the table becomes one card per path and those fields are hidden).
  Counts use a − / + box, durations a list of plain choices. Then how
  long entries stay in *Needs review*; and the old bans: old-block limit
  (default 365 days), how recent an attempt keeps a block from being old
  (default 30 days), and whether old block bans are removed automatically
  (default off; manual bans are never touched). Old-block removal keeps
  blocks marked "do not delete" and blocks still being tried: a banned
  block's traffic never reaches lfd, so the plugin counts it itself — an
  `ag_hits` ipset with a counter per banned range and one rule at the very
  top of the `mangle` table's `PREROUTING` that only counts (it neither
  blocks nor allows anything). It sits ahead of the rented-server list and
  the ban guard, so attempts they drop are counted too. CSF clears the
  counters on every reload: the plugin reads them before its own reloads, and
  `csfpost.sh` puts the rule back afterwards. Its last attempt shows in the
  state tip. IPv6 ranges in `csf.deny` (`/16` to `/128`) get the same counter
  in the IPv6 `mangle` table (`ag6_hits`) while CSF's `IPV6` setting is on and
  the server has a public IPv6 address; their last attempt shows in the same
  tip on the IPv6 row.
- **Notifications** — an *Events and channels* table: seven kinds of event
  (firewall and plugin problems, list filling up, run notices, source problems, allowed-IP violations /
  open services / violations under a ban, combined services file problems, weekly summary) × two channels
  (email, Slack), each cell on or off. Run notices are the bans, suspicious ranges and networks, skips and
  old-block removal; source problems are lists and data that can't be refreshed (rented-server lists and
  allowed services with the reason: the HTTP status, a timeout, a DNS or TLS error, a cut-off transfer, a
  list with no usable range, or one that shrank to less than half — the same reason shows on the list's box
  under Providers; network data, owner data, the Imunify360 list); the
  allowed-IP violation and open-service records are the allowed / ignored /
  server-IP, open-service and violation-under-a-ban rows of *Needs review*,
  sent once per IP, range or ban per day (an ignored IP only once its failed
  attempts reach lfd's own threshold within `LF_INTERVAL`; a violation under a ban only when
  a new IP shows up, and not when an intermediary such as a CDN brought the requests of all its new IPs) and never for what you muted. Both go by email at the end
  of the run and on Slack collected into at most one message per
  `SLACK_BATCH_MIN` minutes (default 60); problems (firewall and plugin, list
  filling up, sources) go to Slack right away (once when they start and once when
  resolved) and by email once a day while they last, and once more when resolved. The email address comes from WHM's Basic WebHost
  Manager Setup (or any address you type); the Slack address is the one set
  there, read at send time and never stored by the plugin. The plugin sends
  the HTML emails and Slack messages itself, so nothing arrives twice. *Send
  test email*, *Send a Slack test*, and the day of the **weekly summary**:
  new block bans, the week's review records, providers CSF and Imunify360
  block most, watched blocks about to expire, list usage, run health, and a
  note when a new version is available. Sent with the first run after the
  chosen hour (`DIGEST_HOUR`, default 9) on the chosen day (default Monday).
  The Slack card sets how often run notices are batched (`SLACK_BATCH_MIN`).

![Notification settings](docs/settings.png)

- **Sources and refresh** — owner/hostname lookups on or off, DNS timeout and
  how long a block's owner is kept before it is looked up again (default 30
  days); the hour the lists are refreshed (default 04:00, server time: the
  first run after it downloads them, so that run takes longer); how often the
  rented-server and allowed-service lists are downloaded again and after how
  many failed days it is reported; how often Imunify360's lists (block list and whitelist) are read
  (default 60 minutes); how often the sites behind a CDN are checked; how many
  blocks have their owner asked per run (`BACKFILL_MAX`, default 50, and
  `IMUNIFY_BACKFILL`, default 200, for the Imunify360 list). Each
  source is one row of the refresh table with its last refresh, and a **Refresh
  now** button starts a run that refreshes that source at once. Each row's
  **How it works** says when the source is tried, what happens when it cannot
  be fetched (a source that fails is tried again every hour) and when the
  report starts: the notification period counts from the first failed
  attempt, not from the last refresh. The
  Providers cards link here.
- **Server** — version and update, CSF's list limits (read-only, with how full
  each list is), a **Server requirements** card listing the tools CSF
  Auto-Group uses (CSF, cron, mail, dig/host, logrotate, flock, timeout, git,
  Imunify360, ModSecurity hit log, sqlite3) and what happens when one is
  missing, **Record keeping** (each row also has **How it works**): how many days History (bans, warnings, manual
  actions, setting changes; default 180), the run records (default 31) and the
  ban history (default 90, at least the counted period of permanent singles) are kept, with
  how many there are now and how far back they go; and the log file: rotated by the
  system's logrotate (`/etc/logrotate.d/csf_autogroup`, written from these
  settings; default 1 MB, 5 compressed archives); where logrotate is missing,
  lines older than a number of days (default 30) are removed instead. A run
  where nothing happened leaves a single line in the log.

*Try before saving* runs a dry run with the unsaved thresholds. Saving writes
`config.env` (previous file kept as `config.env.bak`), updates the crontab and
logs each change as `SETTING (user): KEY: old → new`. CSF's own list limits
(`DENY_IP_LIMIT`, `DENY_TEMP_IP_LIMIT`) are shown read-only with how full each list is; change them in CSF.

## How grouping works

The escalation ladder: a few bad singles in a block turn into a block ban, and a
block that comes back turns into a permanent one.

| Trigger | Action |
|--------|--------|
| `/24` with **≥3** permanent single bans | permanently ban the `/24` (the singles stay) |
| `/24` with **≥5** permanent singles when it is banned (or a watched `/24`) | ban `/24` + `do not delete` |
| announced range (`/17`–`/23`, from the owner cache) with **≥4** singles across **≥2** `/24`s (permanent and temp counted together, each IP once) | flag as suspicious range by email, suggest banning that range; no auto-ban unless `RULE_PFX_ALL_ACT=ban` (then the range is banned, temp by default). Reported again only when a new IP comes in (at most once a day). With a partial ban on the range, only bans after it that hit a service it leaves open count |
| `/16` with **≥5** singles of the same owner across **≥2** sub-units (announced ranges; a `/24` when the range is unknown, `/24` or `/16` and wider; banned blocks count as sub-units, their singles do not) | flag as suspicious network by email; no auto-ban unless `RULE_N16_ALL_ACT=ban`; same repeat rules. The singles of an announced range that is over its own threshold are reported with that range and not counted again here; bans of different owners in the same `/16` are not added together |
| `/24` with **≥3** temp bans at the same time (first time) | temp-ban the `/24` for `RULE_B24_SAME_DUR` (default: same as CSF, `LF_TRIGGER_PERM`; 12h when CSF has no single time), watch it |
| `/24` with **≥3** different IPs (`RULE_B24_SLOW_N`, default 3) temp-banned within `RULE_B24_SLOW_WIN` hours (default 72), even if never at the same time; only bans after the block's last ban or manual removal count | temp-ban the `/24` for `RULE_B24_SLOW_DUR`, watch it; when this path fires on a watched block and it is the block's `RULE_B24_SLOW_REP`th automatic temp ban of the watch (default 5th) it is made permanent |
| watched `/24` with **≥3** temp bans at the same time again (the `RULE_B24_SAME_REP`th temp block ban while watched, default 2nd), or **≥5** permanent singles | permanent ban; temp paths add `do not delete` unless the path's `…_DND=0` |
| plugin's block ban left `csf.deny` without the plugin (CSF drops the oldest unmarked lines when `DENY_IP_LIMIT` is reached) | watch the `/24`, alert by email and in History |
| deny list **≥80%** of its limit (`LIST_WARN_PCT`, Settings → Server) | problem (see [Problems](#problems)) |
| CSF disabled / in testing mode / rules not loaded / `iptables` not found, or LFD not running | problem (see [Problems](#problems)) |
| block ban older than the old-block limit (optional) | remove it |

**What the thresholds count.** Permanent singles count if their date in
`csf.deny` (lfd and `csf -d` write it at the end of the line) is within the
*counted period of permanent singles* (`RULE_B24_PERM_WIN`, default 30 days); older ones stay banned in CSF but
do not count toward the block (`/24`) and network (`/16`) thresholds or the
provider ranking, and when the block is banned they are removed with the
others. Lines without a date count. Temp singles count for as long as each ban
lasts: every run looks at the temp bans since the previous run and takes the
largest number in a block that were banned at the same moment (a temp ban lifted
before it expires counts only until the run before its removal). So the count
does not depend on how often the run starts, and each ban counts for the time
lfd gave it, whatever `LF_TRIGGER_PERM` / `LF_*_PERM` / `CT_BLOCK_TIME` say on
that server. The first run after installing or updating starts counting from
that moment.

**Ban history.** Every run records the single bans since the previous run in
`/var/lib/csf_autogroup/banlog` — from lfd's log (`*Blocked in csf* for N secs`
for temp bans, without a duration for permanent ones), the temp list (manual
`csf -td` bans are not logged by lfd) and `csf.deny` — with when, how long and
why. The record stays after the ban ends (a temp ban expires, CSF drops an old
line when the list is full, lfd's log rotates): a ban that leaves the list
before its time is recorded as ending at that run. It is kept for the ban
history period (default 90 days, at least the counted period of permanent singles). The
temp threshold, the provider ranking, the service behind a PERMBLOCK, the IP
card's *Ban history* and the range card's IP table all read it. The first run
fills it from lfd's log archives.

**IPv6 blocks.** IPv6 has its own rule family (`RULE6_*`, Settings → Ban rules →
*IPv6 block (/64)*). A `/64` is the subnet of one home or server: the same
machine can change its address inside it, so banning single addresses does not
stop it. When at least `RULE6_B64_ALL_N` (default 3) different IPv6 addresses
of one `/64` had a ban that started within the last `RULE6_B64_ALL_WIN` days
(default 7; permanent or temporary, ended or not, from the IPv6 ban history),
the `/64` is temp-banned for `RULE6_B64_ALL_DUR` (both directions) and
watched for `RULE6_B64_ALL_WATCH` days; when it is temp-banned again while
watched (the `RULE6_B64_ALL_REP`th time, default 2nd) it is banned
permanently with `do not delete`. `RULE6_B64_ALL_ACT=warn` only reports it,
`RULE6_B64_ALL_BAN=perm` bans it permanently at once. Addresses allowed on
every port do not count, nor do addresses inside a rented-server list or
provider rule that closes everything or the service of the ban (as for IPv4);
this holds on every IPv6 level. A `/64` that is already banned (by itself or a wider
range), that has no new address banned since its last decision, that holds one
of this server's addresses or whose ban would cut an allowed address
(`csf.ignore`, a one-way advanced allow line) is left alone, the last two
reported as skipped; a plain `csf.allow` line, a temporary allow and a paired
advanced allow line keep passing under the ban and are named in the
notification. The rule only runs while CSF's `IPV6` setting is on and the
server has a global IPv6 address; otherwise the IPv6 section is not shown in
Settings. History, *Active bans*, *Watched*, the notifications and the IPv6
cards show these bans like IPv4 block bans; the IPv6 address card's `/64` row
and the `/64` range card show the rule count and the watch. Old-ban removal
(`BLOCK_EXPIRE_DAYS`, `BLOCK_EXPIRE_AUTO`, `BLOCK_ACTIVE_DAYS`) applies to the
automatic IPv6 range bans in `csf.deny` by the same rule (not "do not delete",
not tried within `BLOCK_ACTIVE_DAYS` by the IPv6 counter), while CSF's `IPV6`
setting is on; they appear under the *Old* filter of *Active bans* with the IPv4
ones and the same button removes both.

**IPv6 sites, networks and announced ranges.** Above the block the IPv6 rule
reports by default; it has the same fields as the IPv4 upper levels and can ban
automatically: a *site* (`/56`, one home or small business
connection; `RULE6_S56_ALL_*`, default 3 addresses from at least 2 different
`/64`s), a *network* (`/48`, the whole connection of an organisation;
`RULE6_N48_ALL_*`, default 4 addresses from at least 2 different `/56`s) and an
*announced range* (`RULE6_PFX_ALL_*`: an IPv6 prefix wider than `/48` in the
downloaded network data, default 5 addresses from at least 2 different `/48`s;
not counted when the network data has no IPv6 file). Addresses are counted as
for the block, within the level's own period (`WIN`, days). The addresses of a
unit that reached its own threshold are not counted again on the level above;
addresses of banned blocks are. An address under an every-port range ban
narrower than a block (for example a `/80`) is not counted on any level, the
way an IPv4 single under a range ban is not; `/64` and wider range bans do not
change the count. A unit already banned as a whole is not
reported; a unit is reported once a day at most and not again without a new
address. A unit that holds one of this server's addresses is not reported
(only the run log names it). Reports go to History (*Suspicious IPv6 site /
network / range*), to *Needs review* (for the review period, while the unit
still reaches its threshold) and to email / Slack in their own section.

With `RULE6_<LEVEL>_ALL_ACT=ban` (Settings → Ban rules → IPv6 site / network /
announced range → *When reached*) the unit is banned instead, exactly like an
IPv6 block: `RULE6_<LEVEL>_ALL_BAN` temp or permanent, `_DUR` the temp ban's
length, `_WATCH` how long a temp-banned unit is watched, `_REP` which temp ban
while watched makes it permanent, `_DND` the `do not delete` mark (defaults:
temp ban, same length as CSF, 180 days, never permanent, no mark). A unit is not
banned again after its temp ban ends unless a new address was banned in it; a
unit whose ban would cut an allowed address is skipped and reported (*Skipped*);
a unit that holds one of this server's addresses is never banned: with *Ban
automatically* it is skipped and reported once a day (*Skipped*, like an IPv4
range or an IPv6 block), with *Report* it is not reported. When the `csf`
command fails the unit is reported instead, with the reason.
An announced range wider than `RULE6_PFX_WIDEST` (default `/40`; a `/32` is a
whole provider) is only reported even with *Ban automatically* selected; the
report says why. Watched IPv6 units of every level appear in *Watched* with
*Stop watching* and *Restart watching* (`--action forget|rewatch <prefix>`).
The rule-count row of a card says when a unit (IPv4 or IPv6) contains one of
the server's own addresses: *not banned* for a path that bans, *not reported*
for a path set to *Report*.

**Leftover CSF IPv6 rules.** While `IPV6` is off in `csf.conf`, `csf -td <IPv6>`
still puts a rule into `ip6tables` and the line into `csf.tempban`; `csf -ra`
then removes the line but leaves the rule, so the address stays cut off
without appearing in any list (`csf -g` does not show it either). Turning
IPv6 off in CSF leaves the rules of the IPv6 temp bans in place at that moment
behind too. Each run reads the `ip6tables` rules and reports a `DENYIN` /
`DENYOUT` rule with no matching line in `csf.deny` (with the files it
includes), or `csf.tempban`; a candidate is read a second time and kept only if
it is still there (a ban being written is not taken for a leftover).
`GLOBAL_DENY` uses its own chain and is not read: a problem in the health strip,
History and email / Slack (*Leftover CSF IPv6 rule*), the address and range
cards (blocked, with the rule and the `ip6tables -D …` command that removes it)
and `ip_info` (`v6_stray` in `gaps`). The plugin does not remove the rule itself.

**IPv6 bans in included files.** CSF applies IPv6 lines of files included
from `csf.deny` (`Include /path`). The plugin reads them (following nested
includes up to five levels) wherever it shows IPv6 bans (address and range cards, *Active bans*,
`ip_info`), and the line names its file. It never edits an included file: such
a line has no *Unban*, and a ban or unban of that address or range from the
panel answers where the ban is.

**Muting IPv6.** An IPv6 address or prefix (`/16`–`/127`) can be muted like an
IPv4 one (cards, *Needs review*, History, *Muted* list; `--action ignore
<IPv6>[/n] DAYS`, `--action unignore`). As for IPv4, a muted unit (or one inside
a muted prefix) is not reported and not shown in *Needs review*; the automatic
block ban does not look at muting.

Watch records expire after the watch period (that of the path that temp-banned the
block last, `RULE_B24_SAME_WATCH` / `RULE_B24_SLOW_WATCH`; `WATCH_DAYS` for watches
outside the rules; all default 180 days), and the log is capped. Single bans covered by a block ban stay in
their lists (temp ones end on their own). A `/24` already covered by a broader
block in `csf.deny` (a `/22`, `/16`, …) is left alone.

### Owner info

Each run sends at most one email; its subject sums up the run, e.g.
`CSF Auto-Group: 2 block bans · 1 suspicious network · 1 temp block ban`. Emails
are HTML (cards and tables that also work in desktop Outlook) with a plain-text
part for clients that don't show HTML.

![A notification email](docs/email.png)

The plain-text part looks like this:

```
185.220.101.0/24 -> 4 permanent singles, permanent block ban
   Owner: AS60729 ARTIKEL10, DE
   - 185.220.101.12   berlin01.tor-exit.artikel10.org  (sshd) Failed SSH login
   - 185.220.101.47   tor-exit-47.artikel10.org  (smtpauth) Failed SMTP AUTH login
```

- **Owner** — ASN and organisation from the local network data (the announced
  ranges the provider ban builds its address lists from: an address belongs to
  the provider announcing the narrowest range that contains it), country from
  CSF's own IP location data (what `CC_DENY` and `CC_IGNORE` use), so the
  provider and country you see are the ones the bans act on. Without the network
  data the provider comes from the owner sources below. The announced range (BGP
  prefix) comes from the **owner
  sources**, asked in the order set in Settings → Sources and refresh → Owner
  lookups: [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) (DNS) and
  [RIPEstat](https://stat.ripe.net/docs/data-api/) (HTTPS), both free and without
  an account or API key. Each can be enabled or disabled and moved up or down;
  when a source cannot answer (timeout, `SERVFAIL`, HTTP error) the next one is
  asked, while "no record" is an answer and stops there. Team Cymru lookups can go
  to a resolver of your choice (`CYMRU_DNS`, e.g. `1.1.1.1`) without touching the
  server's own DNS settings. When CSF has no data for a field, that field comes
  from the owner sources too. The IP card names the source of each, and the
  settings table shows each source's last answer or error. When no source can
  answer, that is not taken as "no data": the cached range and owner are kept and
  shown as an earlier lookup, the IP card says why, and after three failures in a
  run a source pauses for that run (reverse DNS goes on). Cached for
  `OWNER_TTL_DAYS` (default 30 days); after that a run looks it up again (a
  limited number of blocks per run) and the old info is used until then. When
  listed blocks are still not refreshed `OWNER_FAIL_DAYS` (default 3) days
  after that, it is reported like a list that cannot be downloaded; the network
  data has the same warning (`NET_FAIL_DAYS`).
- **Hostname** — each IP's reverse DNS.
- **Reason** — why LFD banned it, from the ban's own comment. ModSecurity bans
  show the rule's message (e.g. `ModSecurity 1302: WP LOGIN VIEW RATE LIMIT…`),
  read from cPanel's ModSecurity hit log with `sqlite3`, or from the rule file
  named in the ModSecurity log when that isn't available.

Lookups are plain DNS queries (`dig` or `host`) with a short timeout. Set
`LOOKUP=0` to turn them off: cached owners are still used, new blocks get none
(suspicious range and network counts go by owner and announced range), and
`csf.rignore` can't be checked, so blocks it would protect are banned too.
When a lookup gets no answer, the resolver itself is checked with a query for
the root zone. If the resolver answers, the fault is in that one name's zone
(a broken reverse-DNS delegation, for example): the name counts as having no
record, exactly as lfd treats it, and the run goes on. Only when the resolver
doesn't answer either are lookups paused for the run, bans that depend on a
`csf.rignore` check put off to the next run, and a DNS problem reported.
`CC_IGNORE` and `CC_ALLOW` don't need DNS: they are checked against CSF's own
data (see the table below). Notification emails end with a link to the plugin
(`https://server:2087/ → Plugins → CSF Auto-Group`).

### Allow lists

Before banning a `/24` (permanent or temp), CSF Auto-Group checks it against
every list CSF uses to say "don't block this". What happens depends on whether
the entry still lets its address through once the range is banned (measured
with real traffic through CSF):

- **The allow still works under a ban** — a full `csf.allow` entry (IP or
  range, also from `Include` files), a temp allow (`csf -ta`), a port rule
  paired with its reverse-direction rule (`tcp|in|d=22|s=IP` +
  `tcp|out|s=22|d=IP`), `GLOBAL_ALLOW` and `DYNDNS` (their CSF chains come
  before the ban chain). The block **is banned**; the allowed addresses keep
  getting through, and the email, the History entry and the range card say so.
- **The allow would be cut by the ban** — `csf.ignore`, `csf.rignore`,
  `CC_IGNORE` (these only stop LFD, they are not firewall allows), a one-way
  port rule (only the incoming or only the outgoing line, a single port or
  `1:65535`; the reply is dropped in the other direction), the Imunify360
  whitelist (its rule returns to CSF instead of accepting), or one of this
  server's own addresses. Nothing is banned and you get one email a day naming
  the entry; the block is listed as *Skipped*. The levels above the block
  (announced range, network, wider network) follow the same rule when they would
  ban automatically: the range is not banned and is listed as *Skipped*.

The checked sources:

| Source | What is checked |
|--------|-----------------|
| `csf.allow` (+ `Include`) | IPs, CIDRs, hostnames, and port-only rules (`tcp\|in\|d=2083\|s=IP`) for a specific address or range; rules that open a port to everyone (`s=0.0.0.0/0`, anything wider than `/8`) are port rules, not allow list entries |
| `csf.ignore` (+ `Include`) | IPs and CIDRs |
| `GLOBAL_ALLOW`, `GLOBAL_IGNORE`, `DYNDNS`, temp allows (`csf -ta`) | CSF's cached lists in `/var/lib/csf` |
| Server's own IPs | a `/24` containing one of this server's addresses |
| `CC_IGNORE` in `csf.conf` | each banned IP's country code or `ASnnnn`, looked up the way LFD does it (CSF's own `iplookup` and geo data, matched like LFD); like LFD, only while `CC_LOOKUPS` is on |
| `CC_ALLOW` in `csf.conf` | CSF's zone files for those codes (the same data CSF loads into its allow sets); any overlap with the `/24` counts |
| `csf.rignore` | a banned IP whose reverse DNS matches (forward-confirmed, like LFD) |
| Imunify360 whitelist (only with Imunify360) | the server's local whitelist: manual entries and search engine bots Imunify whitelisted; expired entries are ignored, refreshed every `IMUNIFY_REFRESH_MIN` minutes (default 60) |

If a check can't be completed because DNS isn't answering, the block is
retried on the next run instead of being banned.

### CSF blocklists

CSF can load third-party lists of bad addresses itself (`/etc/csf/csf.blocklists`:
Spamhaus DROP, DShield, Tor exit nodes, Blocklist.de…). lfd downloads each enabled
list into `/var/lib/csf/csf.block.NAME` and drops incoming traffic from its
addresses on every port; an address on the allow list still passes. An address
in an enabled list shows as *blocklist NAME* in the IP card and in *Measure
impact*, and a later lfd ban on such an address counts as a *Violation under a
ban*, not towards the thresholds. A list that was disabled in `csf.blocklists`
is not counted, even though CSF leaves its downloaded file on disk.

On the *Providers* tab, CSF blocklists are a protection layer next to rented
servers, provider bans and allowed services: a summary tile at the top (lists
on, addresses loaded, last download) and a card that lists every entry of
`csf.blocklists` with its state, how many addresses are loaded and when it was
last downloaded. A list is turned on or off with the same On / Off switch as the
other layers and saved with the Save bar (the confirmation lists the change):
the plugin removes or adds the `#` at the start of that one line and restarts csf and lfd
(`csf -ra`, a few seconds during which the firewall is open), and the change is
written to the settings history. The plugin never turns a list on by itself,
and it only turns off lists it turned on; a list you enabled by hand is shown
as such and left alone. Once a day, at the refresh hour, the plugin checks
each list's source (number of addresses, HTTP code, private or reserved
ranges) and says in the row when a source is empty, does not open or would
also cut local networks. "Details" opens the same window as for providers:
the offending IPs in the list and Measure impact.

lfd downloads an enabled list again when its file is older than the time on the
list's line in `csf.blocklists`; when the download fails it keeps the old file
and tries again every 5 minutes (every 2 hours for the Spamhaus lists). The
plugin looks at the file's age every run: when an enabled list has not been
refreshed for `BKL_FAIL_DAYS` days (default 3) after its time was up, or has no
file or an empty one (it blocks nothing then), it is reported like any other
source that can't be refreshed, and the *CSF blocklists* row of Settings →
Sources and refresh → Refresh says so.

### Country bans

Countries in CSF's `CC_DENY` (everything) and `CC_DENY_PORTS` (CSF's port
list) appear on the *Providers* tab as a
read-only layer: a summary tile and a card with one row per country, its rule,
and how many ranges CSF has loaded. The plugin does not add or remove countries;
that stays in CSF's own settings. "Details" opens the same window as for
providers: the offending IPs from that country (taken from CSF's zone file) with
their current state, and Measure impact, which checks whether requests still
reach the sites from the country's addresses after the ban was first seen. A
country whose zone file lfd has not written yet is shown as having no data.

### With lfd's network ban (LF_NETBLOCK)

CSF has its own block ban: with `LF_NETBLOCK = "1"`, lfd bans a whole block
(`LF_NETBLOCK_CLASS`: `/24`, `/16` or `/8`) permanently when it sees more than
`LF_NETBLOCK_COUNT` bans in it within `LF_NETBLOCK_INTERVAL` seconds. It counts
ban events, so repeat bans of the same IP add up (it needed at least three
different IPs in our tests), it bans at once and permanently, and it also bans a
block with an allowed address or this server's own address inside. It is off by
default.

The plugin works with it on: an lfd network ban shows in *Active bans* as
*lfd network ban* (always permanent, not a plugin ban), and it is written to
History and sent with the run notifications when lfd adds it (bans that were
already there when the plugin was updated are not); the Activity chart and the
weekly summary count it as a block ban. The removal window says how many bans lfd still keeps for
that block: removing the ban does not clear lfd's counter, so lfd may ban the
block again.

With both on, lfd's permanent ban overrides the plugin's temp decision (temp ban
first, watch, then permanent), so *Settings → Ban rules* recommends turning it
off while it is on. The switch is the same On / Off control as the other
settings and is saved with the Save bar: the plugin changes the `LF_NETBLOCK`
line in `csf.conf` to `"0"` and restarts lfd, and the change is written to the
settings history. Installing or updating the plugin never touches it. The
plugin turns it back on only if it turned it off itself; if you turned it off by
hand, the card is not shown.

### AbuseIPDB

With an AbuseIPDB API key (Settings → Server → AbuseIPDB; a free account
allows 1,000 checks a day) the IP card asks AbuseIPDB about the address when
you open it and shows its confidence score, how many reports and reporters
it has, the last report and the usage type; the ban window shows the same
line. Answers are cached (24 hours by default), private and local addresses
are never sent, and the runs and list screens never ask, so the daily limit is
only used by cards you open. The score is shown for your decision; the plugin
does not ban on it. The key is stored in its own root-only file (not in
`config.env`), is handed to the engine on standard input, and only its last
four characters appear in the panel, the log and the settings history.

The range card of a `/24` or narrower range asks AbuseIPDB when it opens,
with one block check (not one check per IP). It lists the addresses in the
range that were reported in the last 30 days, with their score, number of
reports and last report, plus how many there are and the highest score (a
range has no score of its own). The answer is cached for 24 hours like an
IP's, so opening the same card again does not ask again, and it is also
shown in the range's ban window. A free account has 100 block checks a day
(`ABUSE_BLK_MAX`); when they are used up the card says so. AbuseIPDB's
standard plan checks ranges up to `/24`, so wider ranges are not checked. The
card's AbuseIPDB button opens the range's page on the AbuseIPDB site, as the
IP card's opens the IP's page. AbuseIPDB has no
check by provider (ASN) or country, so provider and country views have no
AbuseIPDB part. The score is shown as a badge coloured by its value: grey for
0, amber (attention) for 1–49 and dark orange (serious) for 50 and above.

Once a key is saved the card shows it masked (last four characters) with
"Change" and "Remove key", and five settings: `ABUSE_ON` turns lookups off
without removing the key; `ABUSE_CACHE_H` (default 24, 1–168) is how many
hours an answer is kept; `ABUSE_IP_MAX` (default 1000) and `ABUSE_BLK_MAX`
(default 100) are the daily IP and block lookup limits, after which no new
lookup is sent and the card says the limit is reached (the counter resets on
the server's calendar day); `ABUSE_MAX_AGE` (default 90, 1–365) is how many
days of reports count — block lookups use at most 30, the free plan's limit.

### With Imunify360

Imunify360 puts its own chain at the top of `INPUT` and redirects some traffic
to its WebShield ports in the `nat` table, where it is accepted before CSF's
rules. cPanel's plain ports 2082 and 2083 are redirected for every address;
web and the other cPanel ports (80, 443, 2086–2096) only for addresses on its
grey, splash-screen or captcha lists. Bans that look at the port then no longer
match, because the connection now goes to a WebShield port. These are the partial bans (web only) and country bans
with the port list (`CC_DENY_PORTS`); the provider and rented-server rules sit
in `mangle` already, for the same reason. A banned
address that passes the WebShield check (a real browser does) could still open
the sites. Full bans (single IPs, blocks, "everything") are not affected: CSF
applies them in both directions and Imunify360 only accepts a connection's
first packet.

The plugin closes this with one chain in the `mangle` table's `PREROUTING`
(`AG_GUARD`, `tools/ban-guard.sh`). That table runs before any redirect, so
the connection still carries the port it was sent to, and Imunify360 has no
rules there to race with (it puts its `INPUT` chain back on top within a
minute, so a rule in `INPUT` loses its place). For new incoming connections
only, it applies CSF's allow list first (the same list as the rented-server
rule: a single-port allow passes only on its port) and then the port bans, TCP
and UDP alike (partial bans in `csf.deny` and `CC_DENY_PORTS_TCP` /
`CC_DENY_PORTS_UDP`). UDP bans are copied whether or not this server's
Imunify360 redirects UDP: where it doesn't, the extra rule changes nothing,
because CSF drops that traffic anyway. Other traffic
and this server's own outgoing connections are not touched. A `csfpost.sh`
line puts it back when CSF restarts, and each run checks that it is still
first. The rented-server lists use the same place (see below). While CSF's
`IPV6` setting is on and the server has a public IPv6 address, the same chain
is set up in the IPv6 `mangle` table for IPv6 partial bans in `csf.deny` and
CSF's IPv6 country / provider sets (`cc_6_…`), with the IPv6 allow entries
in `ag6_allow`; if the IPv6 chain cannot be set up, the IPv4 one still
applies, the reason is reported and the plugin tries again every hour.

`bash tools/ban-leak.sh [HOURS]` (read only) checks the web logs of the last
24 hours, or the hours given, for requests that reached the sites while a ban
was in force, layer by layer. Allowed addresses are left out. A request logged
as `HTTP/3` arrived over UDP 443, every other request over TCP: it is counted
only against a ban that closes that protocol's port. It also lists the
rules that rewrite or accept traffic before CSF, and the banned addresses that
sit inside an allow list (those bans have no effect). Requests to sites behind
a CDN are listed separately, not as leaks: the firewall sees the CDN, not the
visitor. IPv6 clients are checked the same way against IPv6 bans, the IPv6
rented-server list and provider sets and the IPv6 allow entries. The report is also saved to `/root/ban-leak-DATE.txt`.

**Sites behind a CDN.** When a site's domain or its www name points to a CDN
(QUIC.cloud, Cloudflare…) or another address instead of this server, its
visitors reach the firewall through the CDN, so a CSF ban can not cut them; the
place to block them is the CDN's panel. `tools/cdn-sites.sh` finds these sites
by DNS every `CDN_REFRESH_DAYS` days (default 1; the plugin runs it; `--show`
lists them). When the check cannot run (no web logs, no `getent`, timeout) for
`CDN_FAIL_DAYS` days (default 3) it is reported with the reason, like a list that
cannot be downloaded. The web logs don't
say which name a request came to, so if one of a site's names goes through a
CDN, that site's requests are treated as possibly behind it.

## Problems

Every problem the plugin reports goes through one record and reaches the same places: a **History** entry
every time it starts, also again on the day it was resolved (*Problem started*; repeated once a day while it lasts) and one when it is resolved (*Problem
resolved*, with how long it lasted), an **email** once a day while it lasts and one when it is resolved, a
**Slack** message once when it starts and once when it is resolved, and a marker in the **status band** and
in *Settings → Server → Server requirements* while it lasts. The weekly summary counts the week's problem
records and names the ones still going on. Which channel gets which kind is set in the *Events and channels*
table.

| Problem | Counted as a problem | Kind |
|---------|----------------------|------|
| Firewall: CSF missing / disabled / in testing mode / rules not loaded, `iptables` not found, lfd not running (with CSF's `IPV6` on and a public IPv6 address on the server, the `ip6tables` rules are checked as well and the record says which set is missing: IPv4, IPv6 or both; when a `csf` command of the plugin failed and CSF's rules are gone, the record names the command and CSF's error and says how to reload them: `csf -r`, then `csf -ra`; a manual action's answer says so too) | at once | firewall and plugin |
| Permanent or temp deny list ≥ 80 % full | at once | list filling up |
| Email cannot be sent (the queue retries for 24 hours) | 30 minutes after the first failed send; reported on Slack | firewall and plugin |
| Slack cannot be sent (also: Slack chosen but no Slack address in WHM) | 30 minutes after the first failed send; reported by email | firewall and plugin |
| State directory not writable, or less than `STATE_FREE_MIN_KB` (default 10 MB) free | at once; kept under `/run` so it is still reported once a day | firewall and plugin |
| Runs skipped because the run lock is held | after two skipped runs; the skipping run reports it (with the PID of the run holding the lock) | firewall and plugin |
| `csf.deny` or `csf.conf` missing | after two runs | firewall and plugin |
| DNS lookups failing (the plugin turns them off for the run; bans whose allow check needs DNS are postponed) | after two runs | firewall and plugin |
| A rule cannot be applied although its list is there: ban guard (`AG_GUARD`), rented-server list rule (`AG_CLOUD`), block counter (`ag_hits`) | after two runs | firewall and plugin |
| A rule is applied for IPv4 but its IPv6 twin cannot be: rented-server list and provider rule (`AG_CLOUD`), ban guard (`AG_GUARD`), block counter (`ag6_hits`) (only with CSF's `IPV6` on and a public IPv6 address; the record names each rule with `ip6tables`' own error, e.g. the IPv6 mangle table is missing on the legacy backend; the plugin tries again every hour) | after two runs | firewall and plugin |
| Rented-server list, allowed-service list, network data, owner data, Imunify360 list not refreshed for longer than its notification period | at once | source problems |
| Imunify360 installed but its firewall rules cannot be read (no chain named `imunify…` reached from `INPUT`; a line with imunify in `nft list tables` is quoted) | after two runs | firewall and plugin |
| Combined services file rejected by Apache, or the web server could not be reloaded | once per problem | combined services file |

## Without cPanel

CSF Auto-Group works on any CSF server. Without cPanel there is no plugin page;
the cron job does the same grouping and sends the same emails, and everything
the page shows is available from the command line:

```bash
./csf_autogroup.sh --status          # same data as the plugin page
./csf_autogroup.sh --dry-run         # what a run would do, changes nothing
./csf_autogroup.sh --lookup 1.2.3.4  # who is this IP?
./csf_autogroup.sh --lookup 2001:db8::1  # an IPv6 address: its state in the CSF files (deny, temporary, allow, ignore)
./csf_autogroup.sh --lookup 2001:db8::/48  # an IPv6 range: its own lines, the wider lines covering it, the records inside
./csf_autogroup.sh --inside 1.2.0.0/16   # what a manual /16 (or /24) ban would cover
./csf_autogroup.sh --events latest 0 50   # the latest 50 events as JSON (after|before TIME N pages)
./csf_autogroup.sh --digest          # preview the weekly summary
./csf_autogroup.sh --config get      # current settings (--config set KEY=VALUE …)
./csf_autogroup.sh --help
```

Requirements: CSF and a working `sendmail` (HTML emails) or `mail` command
(plain text); `dig` or `host` for lookups. Optional: `sqlite3` (ModSecurity rule
messages in ban reasons) and `curl` (Slack).

### Manual install

```bash
cp config.env.example config.env      # edit ALERT_MAIL, MSG_LANG, thresholds
chmod 700 csf_autogroup.sh
( crontab -l 2>/dev/null; echo '*/10 * * * * /path/to/csf_autogroup.sh >/dev/null 2>&1' ) | crontab -
```

## Configuration

All settings live in `config.env` next to the script (see
[`config.env.example`](config.env.example)) and can be edited from the Settings
tab. Key options:

- `MSG_LANG` — `en` or `tr` (plugin, logs, emails, `csf.deny` and `csf.allow`
  comments, the tools, `install.sh` / `update.sh`, the `csf-autogroup` command
  and the engine's `--help`).
- `ALERT_MAIL` — where notification emails go: `whm` (the contact address set in WHM,
  default) or an email address.
- `IE_FIREWALL`, `IE_LISTFULL`, `IE_RUN`, `IE_SOURCE`, `IE_REVIEW`, `IE_SVCX`, `IE_DIGEST` —
  which events go by email; `IC_FIREWALL`, `IC_LISTFULL`, `IC_RUN`, `IC_SOURCE`, `IC_REVIEW`,
  `IC_SVCX`, `IC_DIGEST` — which go to Slack (1 = on, all on by default;
  `*_FIREWALL` = firewall and plugin problems, see [Problems](#problems);
  `*_SOURCE` = sources that cannot be refreshed: rented-server lists, allowed
  services, network data, owner data, the Imunify360 list — when unset it takes the
  value of `*_RUN`, where these were reported before 1.16.18;
  `*_REVIEW` = allowed-IP violations and open services; `*_SVCX` = combined
  services file problems: Apache rejected the new list or the web server could
  not be reloaded, once per problem); `SLACK_BATCH_MIN` — run notices
  and review records go to Slack at most this often (default 60). `NOTIFY` (`all`, `email`, `slack`)
  is the older master switch and still works; the panel writes `all` and
  uses the per-event keys.
- Ban rules: `RULE_<LEVEL>_<PATH>_<FIELD>` — level `B24` (block, /24), `PFX` (announced range), `N16`
  (network, /16); path `PERM` (permanent single bans), `SAME` (temp bans at the same time), `SLOW`
  (spread-out temp bans), `ALL` (single bans of any kind). Fields: `ON` (`1` / `0`; a path that is off
  keeps its settings), `N` threshold in different IPs, `WIN` counted period (`PERM` in days, `SLOW` in
  hours), `DUR` how long the temp block ban lasts (`csf` = the time lfd temp-bans an IP for,
  `LF_TRIGGER_PERM` while `LF_TRIGGER` is on, else 12 hours; or hours 1–168), `WATCH` watch period in
  days, `REP` which temp block ban while the block is watched makes it permanent (`0` = never; a manual
  removal does not reset the count, *Stop watching* does), `DND` whether a block made permanent through
  that path gets `do not delete`, `DNDN` at how many permanent singles a permanent block ban is marked
  `do not delete`. Each block path also has `BAN` (`temp` / `perm`): the permanent-singles path bans
  permanently by default and can be set to a temp ban (then watched and repeated like the other
  paths; banned again only once a new single ban has arrived), the temp paths ban temporarily by
  default and can be set to ban permanently at once. Each block path also has `ACT`: `ban` (the
  default) or `warn`, which only reports the block (*Suspicious block* under Needs review, in the
  email and in Slack) and bans nothing. In `warn`, a block (or a wider unit on the levels
  above) that contains one of the server's own IPs is not reported; the run log names it. The fourth block path, `ALL` (permanent singles
  and singles temp-banned right now, counted together), is off by default. `REP` counts the unit's
  automatic temp bans during its watch, whichever path placed them. Every path has its own settings;
  `config.env.example` lists them with their
  defaults. The two levels above the block count single bans of any kind together (`ALL`): announced
  range (`RULE_PFX_ALL_*`) and network, /16 (`RULE_N16_ALL_*`), each with `ON`, `N`, `SUB` (from at
  least how many sub-units), `ACT` (`warn` = report only, the default; `ban` = ban automatically),
  `BAN` (`temp` / `perm`) and `DUR`. An automatic ban never covers one of the server's own IPs and
  never cuts an allowed address (such a range is listed as *Skipped*, like a block); the single bans inside stay; after
  a temp ban ends the range is banned again only once a new single ban has arrived.
  `RULE_PFX_WIDEST` (17–23, default 17) is the widest announced range handled as a range. Both levels
  also have the paths of the block, off by default: `PERM` (permanent single bans only), `SAME`
  (single bans temp-banned right now) and `SLOW` (different IPs temp-banned within `WIN` hours, even
  if never at the same time; each level counts with its own `WIN`, and after a temp ban of the unit
  has ended it is banned again only once `N` new IPs have been temp-banned). There is a third level,
  the wide network (`RULE_WID_<path>_*`, size `RULE_WID_BITS` = 8–15, default 12; off by default): a
  fixed-size address space wider than a /16, counted regardless of owner, with the same paths. When several
  paths of one unit reach their threshold the heaviest result applies; a unit that reached its
  threshold at a lower level is not counted again above. The upper levels also have `WATCH`, `REP`
  and `DND`: a range the plugin temp-banned automatically is watched for `WATCH` days (listed under
  *Watched*, where the watch can be restarted or stopped), `REP` is which automatic temp ban while
  it is watched makes it permanent (`0` = never, the default) and `DND` marks a range banned
  permanently through that path as `do not delete` (off by default). Automatic range bans are
  treated like block bans everywhere else too: the list-limit check notices one that CSF deleted,
  and old-ban removal (`BLOCK_EXPIRE_*`) removes old unmarked ones.
  `WATCH_DAYS` is the watch period for watches outside the rules.
- `LOOKUP`, `LOOKUP_TIMEOUT` — owner/hostname lookups. `OWNER_SOURCES` — owner
  sources in the order they are asked (`local`, `ripestat`, `cymru`; leave one
  out to disable it). `CYMRU_DNS` — resolver for the Team Cymru lookups (empty:
  the server's own).
- Local network data (the `local` owner source): `NET_FILES` — the files
  downloaded (`ris` announced ranges from RIPE RIS, `ris6` the same for IPv6:
  a provider's IPv6 range list is built from it and the provider rule covers it
  when IPv6 is on (see Rented-server lists), `nro` allocation records:
  registry, country and allocation date, `names` AS names; leave one out to stop
  downloading it, its index is deleted). The files are downloaded at the refresh
  hour every `NET_REFRESH_DAYS` days (default 1) and turned into indexes in the
  state directory; a lookup then reads the index, with no network request. A
  file that could not be downloaded is tried again every hour while the data at
  hand is used; not downloading for `NET_FAIL_DAYS` days (default 3) is reported
  like any other source that does not refresh. `NET_RIS_PEERS` (default 10): a
  range counts as announced when at least this many RIS peers see it. The data
  has its own row in Settings → Sources → Refresh. The registry and allocation
  date on the IP card come from this data whichever source gave the range.

## Files and backup

Settings are in `config.env` next to the script. Everything the plugin learns
while it runs is in its state directory, `/var/lib/csf_autogroup` by default
(the directory of `SAYAC_FILE`). To move the plugin to another server, or to
restore it from a backup, keep both: `config.env` brings the settings back
(including the provider ban, the rented-server lists and the allowed services,
which every run applies to CSF again), the state directory brings back what
cannot be rebuilt.

Cannot be rebuilt (back these up):

| File | What it holds |
|---|---|
| `events.jsonl` | History: bans, notices, manual actions, setting changes, runs (`EVENTS_DAYS`, `RUN_DAYS`) |
| `loghist.v3.jsonl` | work from before History started, read once from the plugin's log (at most 1000 records; not trimmed by `EVENTS_DAYS`) |
| `banlog` | ban history of every IP (`BANLOG_DAYS`) |
| `banlog6` | the same for IPv6 addresses |
| `counter` | watched blocks and ranges, the rule counters and the once-a-day marks |
| `watch6`, `v6.seen` | watched IPv6 units (block `/64`, site `/56`, network `/48`, announced range) and the once-a-day marks of the IPv6 rule |
| `ignored6` | muted IPv6 addresses and prefixes, with their end dates |
| `ignored` | muted addresses and ranges, with their end dates |
| `covers` | when each ban, provider ban, country ban and rented-server rule was first seen (whether a violation came before or after that ban is decided from it) |
| `covers6`, `under6.seen` | the same for IPv6 range bans and the IPv6 rules of rented-server lists and providers, and the IPv6 violations under a ban already reported |
| `restore/` | the single bans a manual range ban removed, offered back when that ban is removed |
| `provider`, `bkl.mine`, `netblock.off` | what the plugin itself applied or changed in CSF (the provider rules in force, block lists it turned on, `LF_NETBLOCK` it turned off): turning a feature off undoes only these |
| `health`, `slack_state`, `*.seen` | problems already reported, so they are not reported again |
| `abuseipdb/key` | the AbuseIPDB key (it is not in `config.env`) |

Rebuilt by the next runs (no need to back up): `owners*` (owner data),
`denemeler` (tried accounts), `cloud/` (with `<list>.txt6`, a list's IPv6 ranges, `groups6`, `.v6fail`, why the IPv6 rule could not be applied, and `.v6kept`, present while an earlier IPv6 rule is still in place), `asn/` (the providers' address lists built from the network data; `asn/probe/` holds lists built on demand for providers that are not banned), `net/` (local network data: announced
ranges, allocation records, AS names), `services/`, `bkl/`, `cdn_sites`,
`imunify`, `imunify_white`, `modsec_msgs`, `mailports`, `ccignore`, the
`*.cache` files, `abuseipdb/c/`, `block_hits`, `block_hits6` (the same for IPv6 ranges), `own_blocks`, `perm_cls`,
`temp.since`, `csfpost.times`, `via` (who brought the requests of a violation under a ban, as measured from the logs; a "could not be measured" answer keeps the list of sources looked at and is asked again when that list changes), `guard.sum`, `.guard.v6fail` and `.hits.v6fail` (why the IPv6 twin of the ban guard or of the block counter could not be applied), `dns.end`, `svcx.*` and `svcx6.check` (the Apache test of the IPv6 combined file; `svcx.sig` the settings each combined file was last written with), `v6stray` (leftover CSF IPv6 rules seen by the last run), `st.geo` /
`st.clp` / `st.sig` (the covering ranges and their rules, kept until an input changes), `st.alw` /
`st.alw.meta` / `st.alc` (the allow entries and their comments, kept until an allow file changes or a temporary allow ends), `karar.json`
(the panel's decisions from the last run, see below), and the queues `mailq`,
`slack_queue`, `slack_last`, `mail.err`, `slack.err`.

`karar.json` holds the part of the panel that the run decides: To check,
Watched, the provider counts and rankings, the activity chart and the run
history. Each run writes it in the background when it ends, and the panel
reads it instead of working everything out again on every page load. Any
command that changes the plugin's files (a run, an action from the panel or
the command line, a settings change) deletes it first; the next page load
then works it out and writes it again. The bans, allows, muted addresses and
the state of each address are still read fresh on every page load. A change
made outside the plugin (for example `csf -d` by hand) shows in those lists
right away, and in To check and the counts after the next run.

Outside the state directory the plugin writes:

- before it edits a CSF file, a copy next to it: `csf.deny.autogroup.bak`,
  `csf.allow.autogroup.bak`, `csf.conf.autogroup.bak`, `csfpost.sh.autogroup.bak`
  (the last one in `/etc/csf` or `/usr/local/csf/bin`, wherever `csfpost.sh` is);
- `/etc/csf/csf_autogroup.services.allow` while **Allowed services** is on
  (turning it off removes the file and its `Include` line);
- `/opt/csf-autogroup/services-all.txt` when the combined services file is on
  (`SVC_EXPORT`), and `/opt/csf-autogroup/services-all6.txt` next to it (empty while no selected source
  publishes IPv6 ranges); turning that option off does not delete them;
- its log (`/var/log/csf_autogroup.log`), the logrotate file, the crontab line
  and the `csf-autogroup` command.

## Uninstall

First turn off **Provider ban**, **Rented-server lists** and **Allowed services** in
the Providers tab and pause the plugin (Settings → General): that removes what
the plugin added to CSF, including the block counter (`ag_hits`) and the ban
guard (`AG_GUARD`). Without the panel, `bash tools/block-hits.sh --remove` and
`bash tools/ban-guard.sh --remove` remove them.

```bash
crontab -l | grep -v 'csf_autogroup.sh' | crontab -
rm -f /usr/sbin/csf-autogroup
# WHM plugin (cPanel):
/usr/local/cpanel/bin/unregister_appconfig csf_autogroup
rm -rf /usr/local/cpanel/whostmgr/docroot/cgi/csf_autogroup /var/cpanel/csf_autogroup
rm -f /var/cpanel/apps/csf_autogroup.conf /usr/local/cpanel/whostmgr/docroot/addon_plugins/csf_autogroup.svg
rm -f /etc/logrotate.d/csf_autogroup
# optional:
rm -f /var/log/csf_autogroup.log
rm -rf /var/lib/csf_autogroup
rm -rf /opt/csf-autogroup
# the copies taken before CSF files were edited (csf.deny's may be the only
# copy of an older list; look before deleting):
rm -f /etc/csf/*.autogroup.bak /usr/local/csf/bin/csfpost.sh.autogroup.bak
# and the directory the plugin was cloned into
```

Existing `/24` bans stay in `csf.deny` until you remove them (`csf -dr <cidr>`).

## Provider ban (experimental)

The **Providers** tab bans a whole provider by its AS number —
useful when violations come from one cloud spread over hundreds of networks, too
many to ban one by one. Since 1.17 the ban is the plugin's own rule, the same
mechanism as the rented-server lists (an address set and a rule in the `mangle`
table, described further down); CSF's `CC_DENY` /
`CC_DENY_PORTS` are no longer used for providers. Everything is managed from
the panel; the wanted state is kept in `config.env`, and every run makes the
rule match it. After a server move, restoring `config.env` brings the provider
bans back (see [Files and backup](#files-and-backup) for the rest).

- **What to block, per provider (up to 50):** every provider has a rule of its
  own, changed from its row with the same window the rented-server lists use:
  *Selected services* (Web — TCP 80, 443 and UDP 443 for HTTP/3 —, SSH, FTP,
  cPanel, mail, DNS, plus other ports), *Everything*, or *Everything except* the
  selected services. A provider added without choosing gets Web. Each service
  carries a badge for how many IPs of that provider hit it; when the provider
  hits a service its rule leaves open, its row says so. The rule cuts only new
  connections coming from the provider: connections this server opens to the
  provider (backups, APIs, outgoing mail) keep working with every rule.
- **Where the addresses come from:** the announced ranges of the local network
  data (`NET_FILES` includes `ris`, the default; `ris6` for the list's IPv6 twin, applied
  with the same rule while IPv6 is on, see Rented-server lists) — the same data that answers "whose address is this" on the IP card,
  and the same rule: an address belongs to the provider that announces the
  narrowest range containing it, so a range another provider announces inside a
  wider one stays out of the list. The data is downloaded once a day by default
  and holds what is announced today; the lists are rebuilt when it changes and
  the screen shows how many ranges are loaded. Until 1.18.12 the lists came from
  the ASN table of iptoasn.com, which can go weeks without an update and kept
  assigning addresses to a provider that no longer announced them; that table,
  its download and the RIPEstat completion that patched its gaps are gone, and
  their files are deleted from the state directory on the first run.
- **Needs the network data:** without the announced ranges on the server
  (`ris` not selected, or not downloaded yet) the lists cannot be built. Lists
  built earlier stay in use, the rule of a newly added provider is not set up,
  and the Providers tab says so.
- **Needs `ipset`:** the rule works with an address set. On a server without
  `ipset` the provider ban is not applied and the tab says so.
- **Moving from CSF's own provider ban:** provider codes (`ASnnn`) found in
  `CC_DENY` or `CC_DENY_PORTS` — written by an earlier version of the plugin or
  by hand — are taken over with the same rule (`CC_DENY` → everything,
  `CC_DENY_PORTS` → its port list). A code is removed from the CSF settings only
  after the plugin's rule for that provider is in place and its address set is
  filled, with one `csf -r`; country codes and the rest of the CSF settings are
  not touched, and a port list an earlier version had written is put back to
  what it was. While the provider ban is turned off in the plugin, or on a
  server without `ipset`, codes in the CSF settings are left alone: CSF keeps
  applying them and the panel shows them as banned.
- **Most blocked providers** sits next to it: **Ban…** on a row adds the
  provider to the list and measures its impact (nothing is applied until you
  save).
- **Details** on a provider row (and on a rented-server box) opens one window
  for both: whether and how the source is banned now, how many offending IPs
  it has and on which services, a hint on which ports would cut them, and a
  table of those IPs (IP, service, last record, where it was recorded, what
  covers it now). The last 24 hours of web requests, mail and logins
  (**Measure impact**) are read only when asked, because large logs can take a minute.
  `csf_autogroup.sh --src-ips ASnnn` (or `cl:list`) prints the same IP list as JSON.
- **What Measure impact reads, and where it can fall short** — the cPanel site
  logs (domlogs) of the last 24 hours. cPanel's statistics run (`cycle_hours`
  in `cpanel.config`, about once a day at a time that drifts) empties each site
  log and appends its lines to the user's monthly archive
  (`~/logs/<log name>-<Mon>-<YYYY>.gz`, one gzip part per run). When a log
  starts after the window, the missing hours are read from that archive: only
  the parts written inside the window, never the whole month. Before any line
  is used, the archive is checked:
  - it belongs to the owner of the log;
  - the part headers match the archive's own first part (look-alike bytes inside
    compressed data are skipped);
  - it decompresses without error from that point;
  - every line is a log line.

  If any check fails, the archive is not used. The same goes when archiving is
  turned off for the user, or the previous month's archive is missing. In each
  of these cases the result says how many sites could not be measured for the
  full 24 hours, the shortest coverage, and why.

  Log times are read with each line's own time-zone offset, so a web server
  logging in another zone does not shift the window.

  Requests count as "behind a CDN" (a ban on the visitor cannot cut them) only
  for sites whose response headers show a CDN (Cloudflare, QUIC.cloud, Sucuri,
  …). A site whose name points to another server that is not a CDN is hosted
  elsewhere, so requests that do reach this server come directly and a ban cuts
  them. When the web server logs the visitor's address from the proxy header
  (LiteSpeed's *Use Client IP in Header*, Apache's `mod_remoteip`), a single
  request cannot be told apart, so the whole CDN site counts as "may come
  through the CDN".

  Since 1.16.59 the other services are measured too, from the logs that CSF's
  `csf.conf` names (the same files lfd reads, with their rotated copies), each
  line by its own time:
  - incoming mail (Exim, received and rejected: sender domain → recipient
    domain),
  - mail sending (authenticated SMTP and failed SMTP logins: account),
  - mail reading (Dovecot IMAP/POP logins and failed logins: account),
  - FTP (Pure-FTPd logins and failed logins: account),
  - cPanel, WHM and Webmail (cPanel's `session_log` for logins, `login_log`
    for failed logins: account and application),
  - SSH (OpenSSH `Accepted` lines, `Invalid user` once per connection, failed
    passwords of existing accounts).

  The result starts with one row per service: entries and IPs, successful
  entries, what the ban (or the ban being considered) does to that service
  (cut, failures only, stays open, closed) and entries from allowed addresses.
  Services without traffic are named in one line. The web details follow, and
  each other service opens from its name: its senders or accounts, and its
  addresses with their state now.
- **Measure impact** before saving: the last 24 hours of logs for that
  provider (web, mail, FTP, cPanel and SSH, as above). For the web part —
  response codes, successful requests, successful POSTs (payment
  notifications, webhooks), examples of failed requests (403, 404, 5xx…: code,
  site, request and an example IP) and non-browser clients, by site. Requests
  are split into sites behind a CDN (a ban does not affect them), allowed
  services, addresses an active rented-server list already closes, and the rest.
  For allowed services the responses they got are listed with the most
  frequent refused requests (which page gave Googlebot a 403, for instance);
  those come from the site or ModSecurity, not from a ban. Allowed addresses
  include your own full allows in `csf.allow` (office, customers).
  - **Crawl signs** for the open addresses: clients that name themselves as
    crawlers, one user agent spread over many IPs, IPs visiting several sites,
    IPs that ask only for pages (no css, js or images) and requests to form and
    API endpoints. When most successful requests carry these signs, the screen
    suggests a ModSecurity rule for the crawler's user agent, which is more
    targeted than banning the whole provider.
  - Every listed IP shows what covers it right now, the same as its IP card:
    single, temp and range bans, a watched block, a provider or country ban
    (with its rule), an active rented-server list and
    port lines in `csf.deny`.
  - Once the provider is banned, requests from open addresses after the ban are
    counted; the first 2 minutes after saving (while CSF and lfd reload) are not
    counted as "the ban did not stop them", and the latest requests are listed
    with time, IP, site and code.
- After saving, the rule is applied right away (CSF is not reloaded); the
  screen shows how many ranges are loaded. Turning it off removes the rule.
- A single ban is judged on its own against every ban that already covers
  its address (a range ban, a partial ban, a banned provider, a country ban in
  CSF or an active rented-server list). The plugin keeps a ledger of when it
  first saw each of these (`covers` in its state directory; a ban that was
  already there when the plugin was updated starts at the update). A single
  banned before the covering ban, or within lfd's counting window after it
  (`LF_INTERVAL`), is left out of the thresholds silently; one banned later for
  a service the covering ban leaves open counts as usual (a Web-only ban
  covers web violations, not SSH ones); one banned later for a service it
  closes does not count and is recorded as a *Violation under a ban*.
  IPv6 addresses follow the same rule (their own ledger, `covers6`) against
  IPv6 range bans and the IPv6 rules of rented-server lists and providers, while
  CSF's `IPV6` setting is on and the server has a public IPv6 address.
- Block bans already inside a banned provider stay in `csf.deny`; they are
  marked *inside a provider ban* (checked against the provider's address list) and
  the Providers tab lists them under *Bans no longer needed* and can remove them.
- The weekly summary lists the banned providers, what is blocked and how many
  ranges are loaded.
- This server's own provider is never banned.

**Allowed services.** Banning a provider also cuts the legitimate services
running there. Services that publish their own addresses can be allowed:
Google (Googlebot, AdsBot, Storebot, Gmail images, site verification), Bing,
Apple, DuckDuckGo, OpenAI, Anthropic (Claude), Stripe, Mollie, Microsoft 365 (Outlook, Exchange
Online), the site monitors UptimeRobot, Pingdom, StatusCake and 360 Monitoring,
ShortPixel (image optimization) and QUIC.cloud (LiteSpeed's CDN and
optimization service), plus your own entries
(`name|https://list` or `name|IP`). They are written to a file included from
`csf.allow` (plain addresses, kept in an ipset); CSF checks the allow list
first, so they pass country and provider bans, on every port. Lists are
downloaded again as often as set under **Refresh** in the card (default every
day, in the first run after the refresh hour, 04:00 by default); a list that fails to download, arrives incomplete
(the connection dropped or timed out, or the JSON is cut off), or returns far fewer
addresses than before, keeps its previous version, and the log says why (a list that really shrank is taken
when the same size comes three times in a row, or at once when the source's address or filter was changed); ranges wider than /16 are
refused (Microsoft 365: up to /12).

Google and OpenAI publish several lists, one per kind of visitor; each shows as
a chip on its box, and removing a chip leaves that kind out while the rest of
the box stays allowed (for example OpenAI without GPTBot). Google: crawlers
(Googlebot), special crawlers (AdsBot and the like), user-triggered fetchers
(site verification, feed readers) and Google's own fetchers. OpenAI: GPTBot
(training crawler), OAI-SearchBot (search) and ChatGPT-User (pages a user asks
for). Anthropic publishes one list for ClaudeBot (training), Claude-SearchBot
and Claude-User, so its box allows all three together. **Exclusions** (`SVC_EXCEPT`) keep single addresses or ranges out of the
allowed lists even when a list contains them; the rest of the list stays
allowed. Exclusions can be IPv4 (an address or a `/8`–`/32` range) or IPv6 (an address or a `/16`–`/128`
range); an IPv6 exclusion is cut out of the IPv6 ranges the same way. Use it when one address of a service keeps violating: a ban on an
allowed address has no effect, because CSF applies allows first. The IP card,
Needs review and History offer this in one step for such an address. The IPv6 address card says when an address is
in an allowed service's IPv6 ranges and offers the same exclusion; those ranges reach CSF only while CSF's `IPV6`
setting is on and the server has a public IPv6 address, and otherwise the card says that the allow is not in CSF
(bans apply to the address).

**Combined services file** (`SVC_EXPORT`, off by default; Settings → Sources
and refresh → Allowed-service lists): the same addresses CSF allows
(exclusions left out) are also written to
`/opt/csf-autogroup/services-all.txt`, one IPv4 address or CIDR per line
(single addresses without `/32`, which Apache's ModSecurity rejects in an IP
list), so a ModSecurity rule (`@ipMatchFromFile`, which takes a single file) or
PHP inside CageFS can treat them as verified services. The file is written
only when the list changes. A new list with less than half of the previous one's lines is kept out
only while the settings that decide the list (sources, their addresses and filters, exclusions) are
unchanged and one of the sources could not be fetched in the last download; a source removed in the
settings, a new exclusion or a source that really shrank is written at once.
When Apache is installed, the new list is first checked with Apache's
configuration test (`httpd -t` with a temporary rule reading it); if Apache
rejects it, the previous file stays and the reason is logged, shown in the
settings and History and sent by email / Slack (Settings → Notifications,
"Combined services file problems"; a failed web server reload too). ModSecurity reads the file only when it starts; with
`SVC_EXPORT_RELOAD` the web server is reloaded with
`/scripts/restartsrv_httpd --graceful` after each change. The IPv6 ranges of the
selected sources (exclusions left out) go to a second file in the same directory,
`/opt/csf-autogroup/services-all6.txt`, one IPv6 address or range per line (single addresses without `/128`,
which ModSecurity rejects like `/32`); `services-all.txt` itself never gets an IPv6 line. The IPv6 file is
written whether or not the server has IPv6 itself (it is for the web server, not for CSF). It always exists while
the option is on, empty when no source publishes IPv6 ranges, so a rule can point at it from the start; its
content follows the same rules (only on change, the same shrink rule, Apache's test first); when the
selected sources no longer have IPv6 ranges it is emptied, never deleted, because a ModSecurity rule
pointing at a missing file stops Apache from starting. When both files change in the same
run the web server is reloaded once. Turning the option
off leaves the files as they are.

The card shows when the lists were last downloaded and where each one comes
from; a built-in source's address can be changed there if the provider moves
it. A source that can't be downloaded for the notification period (default 3 days)
is reported (mail, Slack, Overview, History) until it works again. The rented-
server lists have the same two settings in their card.

`tools/services-allow.sh` does the downloading; the plugin runs it. It also
works by hand (`--check` shows what would change, `--remove` takes it out).

**Rented-server lists (experimental).** Cloud providers publish the addresses they
rent out to anyone (virtual servers); the Providers tab can block those:
Google Cloud, AWS (EC2), Azure, Oracle Cloud, DigitalOcean, Linode and Vultr.
**What to block** is set per box with the same picker as a manual range ban:
*Everything*, *Selected services* (web, SSH, FTP, cPanel, mail sending (SMTP), mail
reading (IMAP/POP), DNS, other ports) or *Everything except* the services you keep open
(for example a list where only port 80 should stay reachable). The service
chips show how many offending IPs from that list hit each service. Only new
incoming connections are dropped in every mode, so connections this server
opens to those addresses (backups, APIs, outgoing mail) keep working; that is
why the picker has no outgoing services here. Lists with the same rule share
one ipset; each list's rule is stored in `CLOUD_MODES`, and a list without one
keeps the former shared `CLOUD_TCP` / `CLOUD_UDP` ports (web by default). Unlike a provider ban, which covers every address a provider announces, the providers' own services stay reachable — the
Google Cloud list has no Googlebot or Gmail. The lists go into an ipset with
one rule in the `mangle` table's `PREROUTING`, ahead of CSF and of
Imunify360: Imunify360 redirects greylisted addresses to its own WebShield
ports and accepts them before CSF's rules, so a rule in `INPUT` never saw that
traffic. `PREROUTING` runs before the redirect, so the rule sees the port the
connection was sent to. What CSF lets in passes here too
(`tools/allow-list.sh`, shared with the ban guard and the leak check):
addresses fully allowed in `csf.allow` (and the files it includes),
`GLOBAL_ALLOW`, DynDNS, temp allows and the allowed services pass on every
port; a single-port allow line (e.g. `tcp|in|d=22|s=…`) passes only on its
port. This server's own IPs are exempt; only new incoming connections are
dropped. Each run checks that the rule is still first and moves it back if
another tool put its own chain in front. A line in `csfpost.sh` puts the rule
back when CSF restarts (in `/usr/local/csf/bin/csfpost.sh` when that file
exists, since CSF then runs only that one). If a service you rely on runs in one of these clouds
and calls your sites, allow its address. `tools/cloud-ban.sh` does the work;
the plugin runs it.

**IPv6.** The same lists and provider rules apply to IPv6 traffic while CSF's
`IPV6` setting is on and the server has a global IPv6 address (checked on every
apply; otherwise no IPv6 rule is set and an existing one is removed, the IPv4
rule stays as it is). The IPv6 ranges come from the same download and the same
filter as the IPv4 ones (a provider's from the network data's `ris6` file) and
follow the IPv4 list: when the download is accepted the IPv6 list is replaced,
when it is rejected the previous one stays. A source that publishes only IPv6
ranges (no IPv4 at all) is accepted on its IPv6 list with the same checks (not
empty, not less than half of the previous list unless the same size comes three
times in a row); on a server where the IPv6 rule is not active its box says so
("IPv6 only … the IPv6 rule is not active on this server") instead of an empty
or failed list, and it is not reported as a source problem. There is no separate IPv6 setting:
each list's rule (everything, selected services, everything except) is the
same, again only for new incoming connections. The exemptions are the same:
IPv6 entries of the allow list and of the allowed services, this server's IPv6
addresses, single-port allow lines on their port, CSF's IPv6 `CC_ALLOW` sets.
The rule sits in the IPv6 `mangle` table's `PREROUTING` with the same chain
names; the sets are `ag6_cloud` and `ag6_cl1`, `ag6_cl2` … (`csf -g` shows an
address in them as `IPSET: Set:ag6_cloud Match:…`). The same `csfpost.sh` line
puts both back after a CSF restart. The Providers tab shows a list's and a
provider's IPv6 range count next to the IPv4 one while the IPv6 rule applies.
Ranges wider than `/19` (rented-server lists) or `/29` (allowed services) are
not taken; their number is shown on the box next to the IPv4 one. The ban guard and the block counter have IPv6 twins too
(see *With Imunify360* and *Settings → Ban rules*); in the IPv6 `PREROUTING` the order is the same: counter, ban guard, rented-server list.

**Boxes (rented servers and allowed services).** Both cards show their lists as
boxes, built-in or your own alike. The built-in boxes are only a starting set:
a box holds one or more sources (download addresses), shown as chips when there
is more than one. On every box you can add a source, remove one (built-in ones
too), change a source's address (**Address**; a built-in one can go back to its
default) or remove the whole box. **Add list** / **Add service** brings back a
removed built-in box or source, or starts a new box: a title (any text), an
optional description and one or more sources, each with its own title, so a box
of your own can have the same shape as the built-in Google or OpenAI boxes.
Titles are kept in `SRC_LABELS`; internal names are made from them. Every source can carry a **filter**: in a JSON
list `field=value`, several conditions joined with `&` (the built-in AWS box
uses `service=EC2`, Azure `name=AzureCloud`; `service=EC2&region=eu-north-1`
takes one AWS region), in a plain text or CSV list `~text` (only lines that
contain the text). If the address is a page rather than a list, a **link
pattern** (`*` matches anything) finds the list on it, as the built-in Azure
box does on Microsoft's download page. With no filter every IPv4 range at the
address is taken. `tools/src-filter.pl` does the filtering for both cards. `tools/filter-check.sh` checks the filters on a live server without touching the firewall: built-in boxes against hand-built copies, and other providers that publish the same ways. In `config.env` your own sources stay in
`CLOUD_EXTRA` / `SVC_EXTRA` as `name|address`; `box--source|address` puts a
source into a box. Boxes also show how many offending IPs fall in each
rented-server list (event log, single bans in `csf.deny` and the temp list).
Clicking that number opens the box's **details**, the same window as a
provider's (see Provider ban).

## Temporary-ban check for other tools

Another tool on the server (for example a WHMCS self-service unblock module)
can ask whether an IP is temporarily banned without loading the panel:

    GET https://SERVER:2087/cpsessNNNN/cgi/csf_autogroup/api.php?a=tempban_check&ip=203.0.113.5

It needs a WHM session of a user with the "all" privilege (the `cpsess` token,
for example from `whmapi1 create_user_session`), like every page of the plugin.
It only reads CSF's temporary list (`/var/lib/csf/csf.tempban`): no lock, no
engine call, nothing written. This is the one call without the panel's CSRF
key, because it changes nothing; every other call stays POST with the key.

    {"ok":true,"blocked":true,"until":1795054000,"ports":"22",
     "rows":[{"addr":"203.0.113.5","start":1795050400,"until":1795054000,"ports":"22","dir":"in"}]}

- A row counts while it is in the file, also when its time looks past: lfd
  removes the row and its firewall rule together. A range row that covers the
  IP counts, and so does a row limited to ports.
- `until` is the latest end among the rows; `ports` lists the ports when every
  row is limited to ports, and is empty when one of them blocks everything.
- No temporary list at all → `{"ok":true,"blocked":false,…}`. A list that
  cannot be read → `{"ok":false,"error":"unreadable"}`, so the caller does not
  take it as "not banned". A bad address → `{"ok":false,"error":"bad_ip"}`.
- Versions before 1.15.110 answer this request with HTTP 405
  `{"ok":false,"error":"POST only"}`.

### What blocks an IP (`ip_info`)

The same kind of call tells what blocks an IP right now and who placed it,
from the plugin's single state record (the one the IP card uses). It runs the
engine, so it is slower than `tempban_check` (well under a second on a test
server) and meant for occasional use, such as when a support ticket is opened:

    GET https://SERVER:2087/cpsessNNNN/cgi/csf_autogroup/api.php?a=ip_info&ip=203.0.113.50

    {"ok":true,"v":1,"ip":"203.0.113.50","blocked":true,"allowed":true,
     "allow":{"type":"plain","src":"csf.allow: 203.0.113.50"},
     "by":[{"kind":"deny_range","entry":"203.0.113.0/24","rule":"all","until":0,
            "source":"plugin","auto":true,"comment":"Auto-grouped /24: …"}]}

- `blocked`: something blocks the IP; `allowed`: an allow entry really lets it
  through anyway (CSF applies allows before bans). `allow.type` is `plain`
  (all ports), `temp` (`csf -ta`), `self` (the server's own address),
  `in_only` (incoming only) or `imunify`.
- `by[].kind` is one of `deny_ip`, `deny_range`, `partial`, `temp_ip`,
  `temp_range`, `cc`, `cc_ports`, `asn`, `asn_ports`, `cloud_list`,
  `blocklist`, `i360_black`, `i360_gray`. `source` is `plugin` (a line the
  plugin wrote), `lfd` (a line in lfd's own form: `lfd: …` in `csf.deny`,
  `lfd - …` in `csf.tempban`) or `other`; `auto` says the ban was placed automatically. `rule` is `all` or
  the closed ports, `until` the end of a temporary ban (0 = none), `comment`
  the line's comment, `lists` the rented-server list names, `file` (optional,
  since 1.19.18) the file the ban line is in when it is not csf.deny itself
  (an IPv6 ban in a file included from csf.deny).
- `complete` is false when something the record does not read could also
  block the IP; `gaps` names it: `deny_include` (csf.deny includes another
  file), `global_deny` (CSF's GLOBAL_DENY is set) or `fw_…` (the firewall is
  not running normally: `fw_off`, `fw_testing`, `fw_norules`, `fw_missing`,
  `fw_unknown`; since 1.19.19, when CSF's `IPV6` is on and the server has a
  public IPv6 address, `fw_norules` is given for the address family whose
  rule set is missing: an empty `ip6tables` set marks IPv6 answers only, an
  empty `iptables` set IPv4 answers only), `csf_busy` (CSF kept a file locked for more than 5 seconds
  while it was being read) or `imunify_rules` (Imunify360 is installed but its
  firewall rules could not be read, since 1.19.15). A caller that removes bans should not act on an
  incomplete answer.
- `locked_read: true` (also in `tempban_check`, since 1.16.49): CSF's files
  were read under CSF's own shared lock. CSF and lfd rewrite these files in
  place; an older version reading without the lock could see one empty for a
  moment and answer "not banned".
- Files and CSF's data are read at the time of the call (csf.deny,
  csf.tempban, the allow files, Imunify360's rules); rented-server lists are
  the ones the plugin applied in its last run.
- Both calls accept an IPv6 address (since 1.19.3) and answer with the same
  fields; `tempban_check` returns each row's address as it is written in the
  file. For IPv6, `ip_info` reads csf.deny with the files it includes (so
  `deny_include` is never in `gaps` for an IPv6 address, since 1.19.18), the
  temporary list and the allow
  files; what it does not read is named in `gaps` only where the server has
  it: `csf_ipv6_off` (CSF's IPV6 setting is off), `v6_geo` (CSF's IPv6 country
  or provider sets), `v6_blocklist` (CSF block lists), `v6_imunify`
  (Imunify360). The plugin's rented-server lists and provider rules apply to
  IPv6 too (since 1.19.14) and are read like for IPv4 (`cloud_list`, `asn`,
  `asn_ports`); the ban guard (IPv4 and IPv6) adds no block of its own. While CSF's IPV6 setting
  is off, an IPv6 line in csf.deny or csf.allow is not reported as a block or
  an allow (CSF does not load it); temporary entries are still reported.
- On an error the answer is `{"ok":false,…}` with HTTP 500; the caller should
  then fall back to its own check, not take it as "not blocked". Versions
  before 1.16.47 do not have this call.

## Development

`bash tests/durum-tablosu/calistir.sh` builds every ban state (single, temp,
watched, block and network bans — full and partial —, a range banned by another
source, a country ban, allow list, warnings) in a throwaway root with stand-ins
for CSF and DNS, runs the engine on each, and prints which actions every panel
screen offers in that state. It checks them against a few rules: no ban that
would have no effect, the same label for the same action everywhere, and no
button that the ban dialog would then refuse. Needs bash and node; nothing is
written to the system.

`bash tests/hiz/calistir.sh` times the state the panel loads on opening
(`--status --json`) on generated server-sized data (1,500 bans, 450,000 lfd log
lines, 6,000 Imunify360 entries, banned providers with 3,000 ranges each) and
lists the slow parts; `SINIR=15` makes it fail above 15 seconds. Run it on
Linux for realistic times. On a server, `AG_PROF=1 csf_autogroup.sh --status
--json >/dev/null` prints the same breakdown for real data, and
`AG_PROF=1 csf-autogroup dry-run 2>&1 >/dev/null | grep PROF` does the same
for a run that changes nothing. Lines with `·` are parts inside a section
(summed over loops), `sayı` lines are counts.

`bash tests/ayar-tutarliligi/calistir.sh` builds a sample value for every
setting the panel can send (from the engine's own source lists and default
addresses) and checks that both the panel's save check (`whm/api.php`) and the
engine's `--config set` accept it. Needs bash and php.

`bash tests/senaryo/calistir.sh` runs the engine's decisions against a scenario
matrix: each protection layer (provider ban with selected services or everything,
rented-server list, partial `/16` ban before or after the violations, allowed
services) × each violation type (web, mail, SSH, mixed, LFD PERMBLOCK) × timing,
and checks whether a suspicious network is hidden or shown, which services stay
open, and whether a block is banned or skipped. `bash tests/senaryo/siniflama.sh`
checks that the engine and the panel put the same lfd notes on the same service;
`bash tests/senaryo/birim.sh` checks small engine helpers on their own.
`bash tests/senaryo/gercek.sh` runs the same scenario matrix against a real
CSF/lfd in a local test VM (WSL2 with CSF installed): bans go into the real
`csf.deny` and are loaded with `csf -r`, rented-server lists are applied with
the real tool (ipset, rule, `csfpost.sh`), provider and country bans go into the
real `csf.conf`, owner lookups use real Team Cymru DNS. The VM's CSF files are
backed up first and restored after every scenario.
`bash tests/senaryo/kur-bulut.sh [cpanel-csf.rpm]` prepares a disposable
Debian/Ubuntu container (root, NET_ADMIN) for the same real-CSF run: it
installs cPanel's CSF from GitHub or from a given `cpanel-csf` package, stubs
the cPanel-only Perl modules, writes a test `csf.conf` and starts lfd; then
`GERCEK=1 bash tests/senaryo/calistir.sh` runs there. Never run it on a
server: it rewrites `csf.conf` and the firewall.

`bash tests/api-uc/calistir.sh` checks the temporary-ban check call with
sample rows taken from a real CSF temporary list (single IP, port, range,
past-looking, several rows, missing and unreadable list) and that it writes
nothing and calls no engine. Needs root and php.

`bash tests/metin/calistir.sh` checks that every concept keeps one name in the
panel, mails and log: old or duplicate names listed in the script fail it.

`bash tests/arayuz/calistir.sh` opens the WHM pages themselves (index.php,
api.php, the real engine and the real CSF files, without WHM) in PHP's
built-in server and drives them with a headless Chromium (Playwright): every
tab at 1280 and 390 px with no horizontal overflow, no clipped badge and no
element past the right edge; the glossary; the IP card and the menu of every
Needs review row; and the Mute → Muted list → Unmute flow end to
end. `GORUNTU=1` keeps screenshots in `tests/arayuz/cikti/`. Root, php, node
and the playwright module are needed; run it on the test VM or container, not
on a server.

## License

MIT — see [LICENSE](LICENSE).
