# Changelog

## 1.19.28

- An intermediary only hides a violation under a ban when it is known: its address is on the server's allow list
  (an allowed service, `csf.allow` or a file it includes, `csf.ignore`, a temporary allow, the Imunify360 allow list;
  for IPv6 the IPv6 allow lines and the allowed services' IPv6 ranges) or Apache wrote port `0` (mod_remoteip takes
  the address from a header only for its own trusted proxies). Before, any connecting address counted, so someone
  connecting directly and writing another address into the client address header made the record *Behind a CDN*
  and it was not reported. An IP whose request was brought by an address not on the allow list is now reported
  as a violation under a ban, and the email, Slack, History, *Needs review* and the cards add a line naming that
  address: either someone connects directly and writes the header themselves, or the intermediary in use has not
  been added to the allowed services. New event fields at the end of `under_ban`: `vu` (how many IPs) and `vu_s`
  (those addresses); `via` now counts only IPs brought by a known intermediary. The same holds for IPv6.
- Several addresses of the same allowed service are written once with its name ("QUIC.cloud (address, address)")
  instead of repeating the name for each address.
- The intermediary's name is found in every allow entry that covers its address; before, only the first one was
  read, so an address also written by hand in `csf.allow` showed without the service's name.
- A "could not be measured" answer is kept with the list of sources looked at; when that list changes (a log
  becomes readable, its path changes) the question is asked again for the same ban instead of keeping the old
  answer until it expires.

## 1.19.27

- *Behind a CDN* is now measured instead of assumed. For a violation under a ban caused by web requests, the plugin
  reads who brought those requests to the server in lfd's counting window before the ban: the web server's error
  log (LiteSpeed writes `[CLIENT:port#vhost]` for a direct connection and `[CONNECTING:port>CLIENT#vhost]` when
  another address brought the request; Apache writes port `0` in `[client ADDRESS:0]` when mod_remoteip took the
  address from a header, and `[peer …]` when `%{c}a` is in `ErrorLogFormat`) and the Imunify360 WebShield access log
  (`PEER:`; new setting `WEBSHIELD_LOG`, default `/var/log/imunify360-webshield/access.log`), which is needed when
  the connecting address in the error log is WebShield itself. One direct line is enough to count as direct.
  Before, a record was treated as *Behind a CDN* whenever the site hit was behind a CDN, so a request that bypassed
  the CDN and reached the server directly (a real leak) was hidden the same way.
- A record is *Behind a CDN* only when an intermediary brought the requests of all its new IPs and none of them was
  banned while CSF was reloading. The row, History and the card name the intermediary ("QUIC.cloud (address)" when
  it is in an allowed-service list, otherwise its address); when nothing in the logs says who brought a request, the
  row says so and lists the sources it looked at, and the IP is reported like any other. That the hit site is behind
  a CDN is kept as information only.
- In a mixed record the email and Slack now list and count only the IPs not brought by an intermediary, with one
  line for the others; before, the whole record was reported with all its IPs.
- The range card's question for a range ban whose record is *Behind a CDN* says the requests came through a CDN or
  another intermediary server instead of only "banned for violations after the ban began".
- New event fields at the end of `under_ban`: `via` (how many IPs an intermediary brought), `via_s` (the
  intermediaries), `vx` (how many could not be measured) and `vq` (the sources looked at). Older records without
  `via` keep the 1.19.26 rule. The same holds for IPv6.

## 1.19.26

- A violation under a ban whose new IPs all hit a site behind a CDN (and none of them was banned while CSF was
  reloading) is no longer reported as a leak: the firewall sees those requests from the CDN's address, so the ban
  cannot cut them. Such a record is not sent by email or Slack any more and the weekly summary does not count it; it
  still goes into History and *Needs review*, under its own name *Behind a CDN* (amber badge, its own filter in both
  lists, its own glossary entry). A record with even one IP outside the CDN, or one banned during a CSF reload, is
  reported as before. The event type stays `under_ban`. The same holds for IPv6.
- Allowed-service sub-lists have one name everywhere: email, Slack, the plain-text lookup and History now use the
  panel's names ("Googlebot", "Special bots", "GPTBot", "ChatGPT user requests" …) instead of "Google · common" and
  the like.
- The IPv6 address card's block / site / network rows and the IPv6 range card name an allowed service's IPv6 allow by
  the service ("the allowed service Googlebot") instead of the raw file name `csf_autogroup.services.allow`; the file
  name stays in the tooltip.
- On phones up to 420 px wide, the finding badge of a *Needs review* row sits under the address (it was beside it, which
  cut a longer address off).

## 1.19.25

- The combined services files (`services-all.txt`, `services-all6.txt`) follow changes made on purpose. A new list
  with less than half of the previous one's lines used to be refused every time, so removing a large source, adding an
  exclusion or a source that really shrank left the old ranges in the file for good. Now such a list is kept out only
  while the settings that decide it are unchanged and one of the sources could not be fetched in the last download
  (the one case the per-source check cannot cover: a source with no previous list that fails); otherwise it is
  written, and an IPv6 list that becomes empty empties the file (the file is never deleted).
- Rented-server lists and allowed services take a smaller list at once when the source's address or filter was
  changed in the settings; before, it was refused like a broken download until the same size came three times in a
  row. A smaller list from an unchanged source still needs the three downloads.
- The IPv6 address card shows when the address is in an allowed service's IPv6 ranges (the service and the range),
  says when that allow is not in CSF (CSF's `IPV6` setting off or no public IPv6 address on the server, so bans apply
  to the address) and offers *Exclude from allowed services* like the IPv4 card. The plain-text lookup shows the same.
  The exclusion window names the service by its shown name (for example "Googlebot", not the source's internal name).

## 1.19.24

- Old automatic IPv6 range bans are removed like IPv4 ones: the same settings (`BLOCK_EXPIRE_DAYS`, `BLOCK_EXPIRE_AUTO`,
  `BLOCK_ACTIVE_DAYS`) and the same rule (an automatic `csf.deny` line that is not "do not delete" and that the IPv6
  counter has not seen tried recently), while CSF's `IPV6` setting is on. They show under the *Old* filter of *Active
  bans* together with the IPv4 ones, the "remove old bans" button and the automatic run remove both, and History,
  the run log and the email list them the same way. Lines added by hand, "do not delete" lines and lines in files
  that `csf.deny` includes are left alone.
- The combined services file has an IPv6 twin: with `SVC_EXPORT` on, the IPv6 ranges of the selected allowed-service
  sources (exclusions left out) are written to `services-all6.txt` next to `services-all.txt`, single addresses
  without `/128` (ModSecurity rejects it as it rejects `/32`). `services-all.txt` stays exactly as before. The IPv6
  file follows the same rules (written only on change, not when it shrinks to less than half, Apache's configuration
  test first, a rejected list remembered and reported); when both files change, the web server is reloaded once. It
  is not deleted when the sources stop publishing IPv6 ranges, since a rule pointing at a missing file stops Apache
  from starting, and for the same reason it exists from the first run, empty when no source publishes IPv6 ranges.
  The settings card shows its path and state.
- Exclusions from allowed services (`SVC_EXCEPT`) take IPv6 addresses and ranges (`/16`–`/128`) too; an IPv6
  exclusion is cut out of the IPv6 ranges the same way an IPv4 one is.

## 1.19.23

- The ban guard (`AG_GUARD`) and the block counter have IPv6 twins in the IPv6 `mangle` table, while CSF's `IPV6`
  setting is on and the server has a public IPv6 address. The guard copies IPv6 partial bans from `csf.deny` and CSF's
  IPv6 country / provider sets (`cc_6_…`) ahead of any redirect, with the IPv6 allow entries in `ag6_allow`; the counter
  (`ag6_hits`) counts attempts against IPv6 ranges in `csf.deny`, and an IPv6 ban row shows its last attempt in the same
  tip as an IPv4 range. The order in the IPv6 `PREROUTING` is the same as for IPv4: counter, ban guard, rented-server
  list. Without the gate nothing IPv6 is set up and IPv4 is unchanged.
- If an IPv6 twin cannot be set up, the IPv4 rule still applies and the tool succeeds; the reason is kept and the plugin
  tries again every hour. The health record for this now covers all three rules (rented-server list and provider rule,
  ban guard, block counter) and names each one with its own reason.
- `tools/ban-leak.sh` also checks IPv6 clients in the web logs against IPv6 bans (`csf.deny`, lfd's temporary bans,
  `csf.tempban`), the IPv6 rented-server list and provider sets and the IPv6 allow entries.

## 1.19.22

- The IPv6 address card has an *Announced range* row, like the IPv4 card: when the network data has an IPv6 file and the
  address's `/48` lies in an announced prefix wider than `/48`, the row shows the prefix, what covers it, the IPv6 rule's
  count for it (while that level is on) and its mute / remove-ban actions. The plain-text `--lookup <IPv6>` prints the
  prefix on the same *Announced range* line as for IPv4.
- An IPv6 address under an every-port IPv6 range ban narrower than a block (for example a `/80`) is no longer counted
  toward the block, site, network or announced range thresholds, the way an IPv4 single under a range ban is not.
  `/64` and wider range bans count as before.
- IPv6 *Violation under a ban* now names the CDN cause too: Apache writes an IPv6 client as `ADDRESS:port`, and the
  tried-accounts scan now drops the port the way lfd does (`LF_APACHE_ERRPORT`), so the site behind a CDN is found for
  IPv6 addresses (History event, *Needs review* row, email / Slack).
- The tried-attempts count of an IPv4 range window no longer counts IPv6 log entries whose address happened to read as
  an IPv4 number (an address starting with `2a03:` was counted in `2.0.0.0/8`).

## 1.19.21

- IPv6 *Violation under a ban*: an IPv6 address that lfd bans while an IPv6 range ban, or the IPv6 rule of a
  rented-server list or provider, already closes the service it hit is now recorded the same way as for IPv4 — a
  *History* event, a *To check* row (per range for a range ban, per address for a list or provider), the IPv6 address
  and range card, and the email / Slack notice (once a day per ban, new addresses only). The plugin keeps a separate
  ledger of when it first saw each IPv6 covering ban (`covers6`); an address banned before the covering ban, or within
  lfd's counting window after it, stays silent; one banned for a service the rule leaves open counts as usual. Only
  while CSF's `IPV6` setting is on and the server has a public IPv6 address; IPv4 is unchanged.
- The card of an IPv6 announced range did not show the range's own rule count when a narrower announcement sat at
  the start of the range (for example a `/36` inside an announced `/32`): the card asked for the prefix of the range's
  first `/48` instead of the range itself. It now counts the range itself when it is announced.

## 1.19.20

- A problem that came back on the same day after it had been reported as fixed (for example the firewall, a list
  filling up or a source that cannot be downloaded) was not written to *History* again: the once-a-day marker that limits
  the email also held back the *History* entry, so *History* showed the problem as fixed while it was back. Every time a
  problem starts again it is now written to *History* (and the log); while it lasts, nothing new is written on each run.
  The email is still sent at most once a day per problem, and Slack is unchanged.
- The status band at the top of the panel took its title and its line below the title from two different orders: with
  a firewall problem and no cron line for the plugin, the title said there is a problem with the firewall and the line
  below it spoke only about the missing cron line. Both now come from one order (paused, firewall: CSF then lfd, other
  serious problems, runs late, runs not scheduled); the missing cron line stays visible on its own chip.
- When the IPv6 twin of the rented-server list and provider rule could not be applied (the IPv6 problem reported since
  1.19.19), the address sets were still in place, and the plugin took that as the rule being applied: the IPv6 address
  card and `ip_info` showed an IPv6 address as blocked by the list (measured with the legacy `iptables` backend and no
  IPv6 mangle table), and the automatic IPv6 decision left such addresses out of its count. While the IPv6 rule is not
  in place, IPv6 addresses are no longer counted as covered by a list; IPv4 is unchanged. When a refresh fails before
  the existing IPv6 rule is touched, the earlier rule keeps working and the addresses stay counted as covered.

## 1.19.19

- Right after a run, *Needs review* showed a skipped block without its reason (and offered a ban even when the block
  holds the server's own address) until the panel's data was rebuilt. The background job that prepares the panel's data
  at the end of a run used the run's temporary directory, which the run removes when it ends; reading the event log
  then came back empty and the row was built from the day's marker alone. The job now uses its own temporary directory,
  so the row comes from the event with its reason. A skipped-block row that has no event behind it still says when the
  block holds the server's own address.
- With CSF's `IPV6` on and a public IPv6 address on the server, the firewall check also looks at CSF's `ip6tables`
  rules: if only that set is missing, the firewall problem is reported (before, only the `iptables` set was checked).
  The state name is unchanged (`norules`); the panel, email, Slack and log say which set is missing (IPv4, IPv6 or both),
  and `ip_info` lists `fw_norules` in `gaps` only for addresses of the family whose set is missing. With `IPV6` off or no
  public IPv6 address nothing changes.
- When the IPv6 twin of the rented-server list and provider rule cannot be applied (measured: with the legacy
  `iptables` backend and the kernel's IPv6 mangle table not loaded, `ip6tables` refuses every mangle command), the IPv4
  rule is still applied and counted as applied; before, the whole rule was reported as failing on every run and the
  list download was counted as failed. The IPv6 problem is reported on its own, with `ip6tables`' error, after two runs
  (firewall and plugin), and the plugin tries the IPv6 rule again every hour and after every CSF reload.

## 1.19.18

- IPv6 bans in files included from `csf.deny` (`Include …`) are now read everywhere IPv6 bans are shown: the IPv6
  address and range cards, the *Active bans* list and `ip_info` (CSF applies them; this was measured). The line names
  the file it comes from (`ip_info`: optional `file` field on the entry). The plugin does not edit an included file, so
  such a line offers no *Unban*, and banning or unbanning that address or range from the panel says where the ban is.
  `ip_info` no longer lists `deny_include` in `gaps` for an IPv6 address (IPv4 is unchanged).
- A unit that is not banned because it holds one of the server's own addresses now says so (*contains this server's
  own address*) in the email, Slack, History, *Needs review*, the IP card and the log; before, it read as an allow-list
  entry ("allowed: server IP"). The `skip_wl` event keeps its fields and adds `self`. Such a row offers no ban, since the
  plugin never bans the server's own address.
- When a `csf` command of the plugin fails and CSF's rules are gone (measured: a `csf -td` that cannot write
  `csf.tempban` exits 1, removes every `iptables` and `ip6tables` chain and writes `/etc/csf/csf.error`; until that
  file is gone CSF refuses every command but `csf -r` with "You have an unresolved error" and exit code 0, and lfd stops
  soon after), the firewall problem reported in the same run names the command and CSF's error, with what reloads the
  rules (`csf -r`, then `csf -ra` for lfd). A manual action that hits this says so in its answer. The plugin does not
  restart CSF by itself.
- An IPv6 address in a state chip is no longer shown in upper case (the card's "Now" heading upper-cased the chip).

## 1.19.17

- IPv6 sites (`/56`), networks (`/48`) and announced ranges can be banned automatically, with the same fields as the
  IPv4 upper levels: *When reached* (report or ban), ban type, temp ban length, watch period, which temp ban while
  watched makes the unit permanent, and the `do not delete` mark (`RULE6_S56_ALL_*`, `RULE6_N48_ALL_*`,
  `RULE6_PFX_ALL_*`). The default is still *Report*. The decision is the IPv6 block's: a unit already banned as a whole
  is left alone, it is not banned again after its temp ban ends unless a new address was banned in it, a unit whose ban
  would cut an allowed address or holds one of the server's own addresses is skipped and reported (*Skipped*, once a
  day), and a unit whose `csf` command fails is reported with the reason. Events, emails and Slack messages are the block's (temp / permanent / made permanent),
  with the unit's name.
- `RULE6_PFX_WIDEST` (default `/40`): an IPv6 announced range wider than this (a `/32` is a whole provider) is only
  reported even with *Ban automatically* selected; the report and the event say why.
- Watched IPv6 sites, networks and announced ranges appear in *Watched* and on their cards, with *Stop watching* and
  the new *Restart watching* (`--action forget|rewatch <IPv6 prefix>`); *Make permanent* works for an automatically
  temp-banned announced range too.
- The rule-count row of an IP or range card (IPv4 and IPv6) says *contains the server's address: not banned* (or *not
  reported* for a path set to *Report*) for a unit that holds one of the server's own addresses, instead of "threshold
  reached".
- An IPv6 block whose `csf` command fails is reported with the reason (*no automatic ban: the csf command failed*), as
  an IPv4 range is; before, only the run log said so.
- Leftover CSF IPv6 rules are shown: while IPv6 is off in CSF, a temp ban on an IPv6 address leaves its `ip6tables`
  rule behind after `csf -ra` (the line is gone from `csf.tempban`, the address stays cut off), and turning IPv6 off in
  CSF leaves the rules of the IPv6 temp bans in place at that moment. Each run reads the rules; a candidate is read a
  second time and kept only if it is still there, and lines in files included from `csf.deny` count as listed. A
  leftover is reported as a problem (*Leftover CSF IPv6 rule*: health strip, History, email, Slack, with the
  `ip6tables -D …` command that removes it), the IPv6 address and range cards show the address as blocked by it, and
  `ip_info` lists `v6_stray` in `gaps`. The plugin does not remove CSF's rule.

## 1.19.16

- A rule set to *Report* no longer reports a block or a wider unit that contains one of the server's own addresses
  (IPv4 and IPv6, every level): it cannot be banned, so there is nothing to review. The run log names it with the
  reason; an older report of such a unit no longer opens a *Needs review* row.
- An Imunify360 rule that drops or rejects all TCP (or all UDP) traffic of an address without naming ports is read as a
  partial ban (*Imunify360 partial ban · TCP closed*); before, it was ignored. An accept rule of that kind is not taken
  as an allow.
- IPv6 automatic decisions follow rented-server lists and provider rules: an address inside a list whose rule is
  *everything*, or closes the service of the ban, is not counted towards an IPv6 block, site, network or announced
  range (the IPv4 counting rule). A list that leaves the service open does not change the count.
- *Needs review*: an IPv6 row is checked against today's count, like IPv4 rows; it leaves the list once the unit no
  longer reaches its threshold (or the level is turned off).
- Rented-server lists and allowed services report how many IPv6 ranges were not taken because they are wider than the
  limit (/19 and /29), next to the IPv4 count, while the IPv6 rule is active.

## 1.19.15

- Imunify360 rules are found by name, not by a fixed list: every chain whose name contains `imunify` (any case)
  reached from `INPUT` (directly or through another chain) is read, so a renamed chain in a new Imunify360 version is
  still read. A rule whose condition does not depend on the address (packet mark, connection state, interface,
  destination, a negated condition) is no longer taken as a decision: an accept-on-mark rule cannot make a blocked
  address look allowed.
- When Imunify360 is installed but none of its chains is reachable from `INPUT` (renamed chains, nftables backend),
  this is now reported as a problem (*Imunify360 rules can't be read*: History, email, Slack, the health strip; it
  quotes a line with imunify from `nft list tables`) instead of silently showing no Imunify360 rule, and `ip_info` lists
  `imunify_rules` in `gaps`.
- A rented-server list or allowed-service source that publishes only IPv6 ranges is accepted (before, it was
  rejected as empty); the same partial-download checks apply to its IPv6 list. Where the IPv6 rule is not active the
  box says the list holds only IPv6 ranges, not that it is empty, and no source problem is reported.
- IPv6 address card: the block / site / network rows no longer repeat the rule of a covering rented-server list or
  provider ban (they say "inside the … ban", the rule is on its own row), and a rented-server list's *everything*
  rule no longer hides *Ban* on a unit while leaving it on the address — address and units follow the IPv4 card's
  rule (a covering range ban, temporary ones included, or a country / provider *everything* ban hides it; a list
  does not).
- History: a manual temporary ban shows *Manual temp ban* and a partial one *Manual partial ban* again (IPv4 and
  IPv6; since 1.15.145 every manual ban was shown as *Manual ban*).
- IPv6 block rule set to *Report*: the server's own `/64` is not reported as a suspicious IPv6 block (it cannot be
  banned).
- Emails with an IPv6 section give both block sizes side by side in the footnote (`block = /24, /64 in IPv6`);
  IPv4-only emails are unchanged.

## 1.19.14

- Rented-server lists and provider rules apply to IPv6 (thirteenth slice of IPv6 support): while CSF's `IPV6`
  setting is on and the server has a global IPv6 address, the same rule is set in the IPv6 `mangle` table
  (`PREROUTING`, chain `AG_CLOUD`, sets `ag6_cloud` / `ag6_cl<N>`) with each list's own policy and only for new
  incoming connections. When IPv6 is off or the server has no global IPv6 address no IPv6 rule is set and an existing
  one is removed; the IPv4 rule does not change. The same `csfpost.sh` line restores both after a CSF restart.
- Each list's IPv6 ranges are taken from the same download and filter (a provider's from the network data's IPv6
  file) and follow the IPv4 list's acceptance: an accepted download replaces them, a rejected one keeps the previous
  ones. Ranges wider than `/19` are not taken.
- IPv6 exemptions match IPv4: IPv6 allow entries (plain, temporary, advanced single-port lines on their port), this
  server's IPv6 addresses and CSF's IPv6 `CC_ALLOW` sets pass the rule.
- Allowed services: the sources' IPv6 ranges are written to the allow file while IPv6 is on (ranges wider than
  `/29` are not taken); a change is applied to CSF's IPv6 allow set without `csf -r`. The exception list and the
  exported combined file stay IPv4.
- The IPv6 address and range cards, the plain lookup and `ip_info` show a rented-server list or provider rule that
  covers the address; the Providers tab shows the IPv6 range count of a list and a provider next to the IPv4 one.

## 1.19.13

- IPv6 sites, networks and announced ranges (twelfth slice of IPv6 support): above the IPv6 block the rule only
  reports, it never bans. A site (`/56`, `RULE6_S56_ALL_*`), a network (`/48`, `RULE6_N48_ALL_*`) and an announced
  range (an IPv6 prefix wider than `/48` in the downloaded network data, `RULE6_PFX_ALL_*`) are reported when enough
  different addresses from enough different sub-units had a ban within the level's period. The addresses of a unit
  that reached its own threshold are not counted again on the level above; addresses of banned blocks are. Reports go
  to History (*Suspicious IPv6 site / network / range*), to *Needs review* and to email / Slack in their own section;
  once a day at most and not again without a new address. Settings → Ban rules has a tab per level; the IPv6 address
  card's `/56` and `/48` rows and the range card show the rule count.
- *Needs review* now also lists suspicious IPv6 units and skipped IPv6 blocks (including the `/64` reports of
  1.19.12), for the review period.
- IPv6 muting: an IPv6 address or prefix (`/16`–`/127`) can be muted, its mute changed or ended from the cards, the
  *Muted* list, *Needs review* and History (`--action ignore <IPv6>[/n] DAYS`, `--action unignore`). As for IPv4 it
  stops the reports and the *Needs review* rows of what it covers; the automatic block ban does not look at it.
- History's menu on an IPv6 row now offers banning an unbanned block, site or network, muting and the card.
- The email footer explains the IPv6 unit sizes when an IPv6 unit is in the message.

## 1.19.12

- Automatic decision for IPv6 blocks (eleventh slice of IPv6 support): a separate rule family for IPv6 (`RULE6_*`,
  Settings → Ban rules → *IPv6 block (/64)*, the same table as the IPv4 levels). When at least `RULE6_B64_ALL_N`
  (default 3) different IPv6 addresses of one `/64` had a ban that started within the last `RULE6_B64_ALL_WIN` days
  (default 7; permanent or temporary, ended or not), the `/64` is temp-banned (both directions, for
  `RULE6_B64_ALL_DUR`, default same as CSF) and watched; banned again while watched, it is made permanent (do not
  delete). It can be set to report only or to ban permanently at once. Addresses allowed on every port do not count;
  a block that is already banned, has no new address since its last decision, holds one of the server's addresses
  or whose ban would cut an allowed address (`csf.ignore`, a one-way advanced allow line) is left alone, the last two
  reported as skipped. A plain `csf.allow` line, a temporary allow and a paired advanced line keep passing under the
  ban. The rule only runs while CSF's `IPV6` setting is on and the server has a global IPv6 address.
- These bans appear in History (*IPv6 block ban*, *Temp IPv6 block ban*, *Made permanent*, *Suspicious IPv6 block*,
  *Skipped*), in *Active bans* as automatic bans, in *Watched* with *Stop watching*, and in the email / Slack
  notifications in the same sections and line format as IPv4 block bans. The IPv6 address card's `/64` row and the
  `/64` range card show the rule count (count / threshold, what happens when it is reached) and the watch. From the
  command line: `--action forget <IPv6 /64>`. A dry run shows the decision; `--dry-run --set RULE6_…` tries a value.

## 1.19.11

- IPv6 range card (tenth slice of IPv6 support): an IPv6 range typed into *IP lookup* (`2001:db8::/48`, any width
  from `/1` to `/127`; `/128` opens the address card) or clicked in *Active bans*, *History* or on the address card's
  `/64`, `/56` and `/48` rows opens a card laid out like the IPv4 range card: the state now with the range's own ban
  lines and their actions (remove each layer, make a temporary ban permanent, change its duration; ban a block, site or
  network that is not banned), the wider lines covering it, and the records inside it (single addresses and narrower
  ranges, bans, allows and `csf.ignore` lines), each opening its own card. The card is redrawn after an action. While
  CSF's `IPV6` setting is off, csf.deny and csf.allow lines are not counted, as on the address card. From the command
  line: `--lookup <IPv6 range> [--json]`.
- *Make permanent* is no longer offered for a temporary IPv6 range ban whose width is not `/64`, `/56` or `/48`
  (those are the only widths a range can be banned with; the action was refused).
- The Activity chart and the weekly summary count a manual ban of an IPv6 range as a block ban, by the same rule as
  IPv4 (a single address is not counted); the summary's list of new bans includes it.
- *History*: changing the duration of a temporary allow shows *Allow changed* (it said *Ban changed*), and every
  duration change shows the new duration. IPv4 and IPv6 alike.

## 1.19.10

- *Change duration* for IPv6 (ninth slice of IPv6 support): a temporary ban of a single IPv6 address or of an IPv6
  range, and the temporary allow of a single IPv6 address, get a new duration counted from now, with the same port,
  direction and note, as for IPv4. Offered on *Active bans* and *Manual allows* rows, on the IPv6 address card and on
  the card's `/64`, `/56` and `/48` rows. A temporary line CSF cannot find again (written by hand in long or
  upper-case form) is left as it is and reported. From the command line: `--action chttl <IPv6 address or range>
  --ttl SECONDS` (`--layer allow` for an address's temporary allow).
- *History* rows of an IPv6 address or range carry the *Now* chip like IPv4 rows (banned, banned temporarily with
  the time left, partially banned, allowed, inside a wider range ban, not banned) and offer the actions that apply
  to it now; a row with no action shows no menu button.
- When the status output holds more IPv6 lines than it carries (500), *Active bans* says how many are shown out of
  the total.

## 1.19.9

- Manual bans for an IPv6 range (eighth slice of IPv6 support): the IPv6 address card's `/64` (block), `/56` (site)
  and `/48` (network) rows can ban that range, permanently or for a set time (every port), remove the range's own
  ban and make a temporary one permanent; *Active bans* rows of an IPv6 range offer *Remove ban* (per layer) and
  *Make permanent*. A range that holds one of this server's IPv6 addresses is not banned; a range that overlaps an
  allow entry (an allowed address inside it, or a wider allowed range) asks for an extra confirmation, and the allowed
  addresses keep passing. The address given is reduced to the range's network address before it is written. Single
  bans inside the range are left in place. The same from the command line: `--action banpfx <IPv6>/64|56|48`
  (`--ttl`, `--replace`) and `--action unban <IPv6 range>` (any width; removes the range's own csf.deny line, written
  in any form, or its temporary entry).
- The IPv6 address card and the status output write a range by its network address (a csf.deny line written as
  `2001:db8::5/64` shows as `2001:db8::/64`, the way CSF loads it).

## 1.19.8

- IPv6 lines join the overview's main lists (seventh slice of IPv6 support), by the same rule as IPv4 lines:
  *Active bans* lists every IPv6 range ban in CSF (permanent, temporary, by port) and the single IPv6 addresses
  banned from the panel, with their state now, the line's comment and when it was added; *Manual allows* lists the
  IPv6 allows given from the panel. The row menu of a banned single address offers *Remove ban* and, for a temporary
  ban, *Make permanent*; an allow row offers *Remove allow*. Search, sorting, the filter chips and the counts
  (including the *Active bans* box) include the IPv6 rows. lfd's single-address IPv6 bans, `csf.ignore` lines and
  lines from files included into csf.allow are not listed, as with IPv4; the IPv6 address card still shows them.
  While CSF's `IPV6` setting is off, the csf.deny and csf.allow lines are left out of the lists (they are not
  rules); temporary entries stay.
- The separate "IPv6 entries" card is gone.
- The status output's IPv6 rows carry who placed the line (`k`: `manual`, `lfd` or `ext`) and when (`ts`: the date
  CSF appended to the csf.deny / csf.allow line, or the temp entry's start; 0 when unknown).

## 1.19.7

- Manual actions for a single IPv6 address (sixth slice of IPv6 support): the IPv6 address card can ban the
  address (permanently or for a set time, every port), remove that ban, allow
  the address (permanently or for a set time, with a note) and remove that allow. The same from the command
  line: `--action ban1 | unban | allow1 | unallow1 <IPv6>` (`ban1 --replace` makes a temporary ban permanent). The actions are offered only while CSF's `IPV6`
  setting is on; a ban by service and a ban of an IPv6 range are not available yet.

## 1.19.6

- Ban history for IPv6 addresses (fifth slice of IPv6 support): the bans lfd places on an IPv6 address are recorded
  from lfd's log, the temp list and `csf.deny`, in a file of their own, and the IPv6 address card shows them (when,
  temporary or permanent, how long, why).
- An lfd log line about an IPv6 address is no longer read as a ban of an IPv4 address when the reverse-DNS name on
  that line contains a dotted quad.

## 1.19.5

- An IPv6 line in an allow file whose address embeds an IPv4 address (`::ffff:a.b.c.d`) is no longer counted as an
  allow for that IPv4 address. IPv6 lines are read only by the IPv6 reader.
- IPv6 lines in allow files are skipped in the fast path of the allow-list reader instead of being handed to the
  slower per-line path.

## 1.19.4

- The overview has an "IPv6 entries" card (fourth slice of IPv6 support): the IPv6 lines of the CSF files, with the
  same state wording as everywhere else (permanently banned, temporarily banned with the time left, partial ban
  with what it closes, allowed, ignored by lfd) and the line's comment. A single address opens its IPv6 card. Lines
  that come from files included into csf.allow are counted per file instead of listed. The card is drawn only when
  such lines exist.
- While CSF's `IPV6` setting is off, an IPv6 line in csf.deny or csf.allow is no longer treated as a ban or an
  allow: CSF does not turn these lines into rules in that state. The IPv6 card and the new list show the line as
  "in the file, not a rule" and `ip_info` does not report it; temporary entries still count.

## 1.19.3

- The two calls made from outside, `tempban_check` and `ip_info`, accept an IPv6 address and answer with the same
  fields (third slice of IPv6 support). `tempban_check` matches a row written in any spelling of the address and a
  covering prefix of any width. `ip_info` reads csf.deny, the temporary list and the allow files for IPv6; anything
  else that could block the address on that server is named in `gaps`, so the answer is marked incomplete rather
  than guessed. Answers for IPv4 are unchanged.

## 1.19.2

- SSH attempts are attributed to the real client. sshd writes the user name sent by the client verbatim in front of
  ` from <address> port <n>`, so a name such as `root from 203.0.113.7` produced a line with two addresses; the
  attempt list on the IP card and the SSH part of "Measure the effect" read the first one. They now read the client
  at the end of the line, as CSF 16.37 does, and user names that contain spaces are no longer skipped. Bans were not
  affected: they are read from the lines lfd writes.

## 1.19.1

- Second step of IPv6 support: the panel's IP lookup accepts an IPv6 address and opens a card for it. The card shows
  the address in its standard short form, its current state (banned, partly banned, allowed, not banned), its own
  deny and temporary lines, the allow entry and `csf.ignore`, and the state of its `/64`, `/56` and `/48`. It says
  when IPv6 is switched off in CSF. Owner, ban history, rule counts and actions are not there yet for IPv6; the card
  says so instead of showing empty sections.
- Nothing changes for IPv4 cards.

## 1.19.0

- First step of IPv6 support: `--lookup` accepts an IPv6 address and reports its state in the CSF files: a single deny
  line, a covering prefix ban, an advanced (port) deny line, temporary bans with the time left, allow lines (plain,
  prefix, advanced, temporary) and `csf.ignore`. The answer also carries the address's `/64`, `/56` and `/48` and
  whether a ban covers each as a whole. A line written by hand in the long or upper-case form matches the same address.
  Owner, ban history, counts and actions are not there yet for IPv6, and the panel does not open an IPv6 card yet.
- Nothing changes for IPv4: IPv6 goes through a path of its own and none of the IPv4 readers are touched.

## 1.18.16

- Texts that still said "ASN data" after the old table was removed now name the network data: the provider ban
  description, the empty-list note on a provider, the "measure impact" note, the source line of the IP card, the
  description of the source notification class and the "applying settings" notice.

## 1.18.15

- Settings → Sources: when the check of a CSF blocklist source fails without an HTTP code (name does not resolve, time
  limit, broken transfer), the list's line says why. It only said "source could not be reached".

## 1.18.14

- Internal: "how long has this source been failing, and is that past its notification period" is measured in one
  place for every source (rented-server lists, allowed-service lists, network data, Imunify360 list, CDN scan, CSF
  blocklists). Five functions computed it separately. Reports and the refresh table show the same numbers as before.

## 1.18.13

- A source that cannot be fetched is tried again every hour, whichever source it is. The Imunify360 list and the scan
  of the sites behind a CDN were tried again in every run: with an agent that does not answer, or a scan that runs
  into its time limit, every run waited for that limit. The lists and the network data already worked this way.
- The check of the CSF blocklist sources keeps the previous list when a source cannot be downloaded. It deleted the
  list on any answer other than 200, and it took a transfer that broke off halfway for the whole list. The download
  goes through the same function as the other lists now (exit code, incomplete transfer, size limit).
- `cloud-ban.sh` and `services-allow.sh` write their status files under a temporary name of their own process, so two
  runs at the same moment cannot write into each other's file.
- Settings → Sources → Refresh: the source-of-owner description said "when CSF has no data"; it is the network data.

## 1.18.12

- The old ASN table (`ip2asn`) is gone. Provider data has one source now, the announced ranges of the local network data:
  the provider ban lists (IPv4 and IPv6), the provider shown on the IP card, the server's own provider and the provider
  names all come from it. Removed with the table: its download, the settings `GEO_REFRESH_DAYS`, `GEO_FAIL_DAYS`,
  `ASN_RIPE`, `ASN_RIPE_DAYS` and `ASN_RIPE_FAIL_DAYS`, the two rows in Settings → Sources → Refresh, the two "cannot be
  refreshed" reports, and `tools/asn-data.sh` / `tools/asn-fill.pl`. The table file and the completion records are deleted
  from the state directory on the first run; leftover lines in `config.env` are ignored.
- The provider ban needs the network data. Without the announced ranges on the server (`ris` not selected in `NET_FILES`,
  or not downloaded yet) lists built earlier stay in use, the rule of a new provider is not set up, and the Providers tab
  and the log say why.
- A network data file that is selected but has no index yet is downloaded in the next run and no longer waits for the
  refresh hour (a file added by an update, or one selected again in Settings).

## 1.18.11

- The network data has a fourth file, the announced IPv6 ranges (`ris6`, on by default). With it the IPv6 twin of the
  provider ban lists is built from the same source and by the same rule as the IPv4 lists (the narrowest announced range);
  until now it still came from the old ASN table. A saved `NET_FILES` without `ris6` keeps working as before.

## 1.18.10

- With the network data on the server, the provider of an address is read from it everywhere, not only for the ban lists:
  the Provider line of the IP card, the server's own provider (which is never banned), the coverage check for a provider
  whose list is not built yet, the provider names, and the address list behind "Details" / "Measure impact" for a provider
  that is not banned. The panel and the ban now answer "which provider" from the same data; the old ASN table could name a
  different provider for the same address. Without the network data nothing changes.
- `tools/asn-profile.sh` takes a provider's address ranges in the same order as "Measure impact" in the panel: the applied
  list of a banned provider, then the network data, then the ASN table. It used to read only CSF's copy of the ASN table.

## 1.18.9

- Provider ban lists are built from the network data when its announced ranges are on the server: the same data and the
  same rule as the owner shown on the IP card (an address belongs to the provider announcing the narrowest range that
  contains it). The ASN table used until now can go weeks without an update at its source; most of the addresses it still
  assigns to a provider that no longer announces them are announced by another provider today, and those were being closed
  too. The lists are rebuilt on the first run after the update, so their sizes change. The RIPEstat completion is not needed
  with this source and its row in Settings says so; without the announced ranges (and for IPv6 lists) the ASN table is used
  as before.

## 1.18.8

- The IP card shows its verdict sooner: to find out whether one address is allowed, the first stage of the card loaded the
  whole allow list (`csf.allow` with its includes and the allowed services, thousands of entries). It now reads the answer in
  one pass from the allow entries the engine already keeps for the status record. The answer is unchanged; when the kept
  entries are missing or out of date the list is loaded as before.

## 1.18.7

- A few addresses whose reverse DNS can't be resolved no longer count as a DNS failure of the server. Three unanswered
  lookups in a row (for example the addresses of one block whose reverse zone is broken) paused all lookups for the run,
  raised "DNS lookups failing", and put off the ban of that block and of every other block in the same run, on every run.
  An unanswered lookup now makes the engine check the resolver with a query for the root zone. If the resolver answers,
  only that name is at fault: it counts as having no record, as lfd treats it for `csf.rignore`, the block is banned and
  the log says so once per run. Lookups are paused and the problem reported only when the resolver doesn't answer either.

## 1.18.6

- Faster read-only requests (panel cards, status, the WHMCS endpoint): the consistent copy of the CSF files that these requests
  read from started one helper program per file in the CSF directories, and several more per copied file. The links are now
  made with one call per directory and each file is copied with a single program; kept data is read in place, and dates,
  signatures and the lfd check are worked out inside the shell. The answers are unchanged.

## 1.18.5

- Faster start for every command (panel requests, the WHMCS endpoint, the run itself): the engine started dozens of small
  helper programs before doing any work. Paths of its state files, the settings read from `csf.conf` and the port lists of
  rules are now worked out inside the shell. The answers are unchanged.

## 1.18.4

- Faster state record for requests that need nothing else (the WHMCS endpoint `--ip-info`, `--obj-state`): the allow entries were read
  from `csf.allow`, its included files and the other allow sources and rebuilt for every question. They are now kept and
  reused until one of those files changes, a temporary allow is added or ends, or an hour passes. The answers are
  unchanged.

## 1.18.3

- Faster state record on servers with Imunify360: the members of Imunify's sets were all loaded for every request and
  walked for every address asked about. Only the members that can cover the addresses in question are loaded now. The
  answers are unchanged.
- Diagnostics: `AG_PROF=1` splits the "allow, ignore" step of the IP lookup into its parts.

## 1.18.2

- IP card opens in two steps. The verdict — who the address belongs to, what closes it, whether it is allowed or muted,
  the state of its block, range and network, and the action buttons — is drawn as soon as it is known; the ban history,
  tried accounts, rule counts and AbuseIPDB follow a moment later, with a "loading" note in their place until then.
  Before, nothing was drawn until everything had been computed.

## 1.18.1

- Faster IP card, range card and status rows: three pieces of work that every panel request repeated are now done once.
  The state record is computed for the IP and its upper levels in one pass (it ran twice and loaded all its inputs
  twice); the covering ranges (country, provider, rented-server and block lists) and their rules are kept until one of
  their inputs changes instead of being rebuilt on every request; the owner cache is loaded once per request. The answers
  are unchanged.

## 1.18.0

- **Owner data from local network data.** The plugin now downloads three public files once a day, at the refresh hour,
  and keeps them as indexes in its state directory: the announced ranges (RIPE RIS), the allocation records (registry,
  country, allocation date) and the AS names. An owner lookup reads these indexes with no network request, so IP cards
  and runs no longer wait for an outside service. The new owner source `local` is first in the default order
  (`OWNER_SOURCES=local,ripestat,cymru`); RIPEstat and Team Cymru remain as fallbacks when the data is not there yet.
  The IP card shows the registry and allocation date again, whichever source gave the range.
- New settings: `NET_FILES` (which files are downloaded), `NET_REFRESH_DAYS`, `NET_FAIL_DAYS` and `NET_RIS_PEERS` (how
  many observation points must see a range for it to count as announced). The data has its own row in Settings →
  Sources and refresh → Refresh, with "Refresh now" (`--refresh net`); a file that cannot be downloaded is tried again
  every hour, and is reported after `NET_FAIL_DAYS` days like any other source.
- Download errors now name a damaged compressed file, a file in the wrong format and a file shorter than expected
  instead of "reason not recorded".

## 1.17.18

- **Fixed: every IP card waited for an owner source that was not answering.** When the first owner source timed out, the
  next one answered — but each panel request started from scratch and waited for the same timeout again. A source that
  could not be asked is now moved to the end of the order for ten minutes: the sources that answer are asked first, and
  the failing one is only tried if they fail too. The card still names the source that could not be asked and why; after
  ten minutes it is tried first again.
- **Changed default: owner sources are asked in the order RIPEstat, Team Cymru** (was Team Cymru first). Measured on the
  same set of addresses, RIPEstat answered every query in under a second while Team Cymru left some unanswered and took
  over two seconds for many. Servers that never set `OWNER_SOURCES` follow the new order; the order can be changed under
  Settings → Sources and refresh. With RIPEstat answering, the IP card shows no registry / allocation date (only Team
  Cymru provides them).

## 1.17.17

- IP card opens sooner: the reverse-DNS lookup (hostname and its forward check) now runs while the deny list is read and
  the owner is looked up, instead of before them. The result is the same.
- Measure impact: the per-service detail headings no longer repeat the request and IP counts already shown in the
  service table above them.
- Diagnostics: `AG_PROF=1` now splits the owner lookup into its parts (local ASN / country data, each owner source).

## 1.17.16

- **Fixed: rented-server list / provider rules and ban protection let traffic through while they were being rebuilt.**
  Whenever the rules were set up again (after a list refresh, after CSF reloads, after an allow-list change) the chain
  was emptied first and the rules were added back one command at a time; until the last rule was in, the chain blocked
  nothing. On a busy server a persistent crawler got its requests through in exactly those seconds. The rules are now
  loaded in one operation (`iptables-restore --noflush`): the chain goes from the old rules to the new ones with no
  moment in between, and the rest of the table is untouched. If `iptables-restore` is not available next to `iptables`
  the old way is used.
- **Fixed: "Measure impact", the leak report and the ASN profile counted every web request twice on cPanel.** cPanel
  shows each site log under two paths (`domlogs/SITE` and `domlogs/USER/SITE` are the same file); both were read. Log
  files are now taken once each.

- Overview: the "To review" card showed an arrow next to the number of rows in the list, but the arrow compared how many
  items were flagged in the period with the period before — a different measure, so it read as the list having grown.
  The card now says it in words ("3 flagged in the last 7 days"); the earlier period's count is in the tooltip.

## 1.17.15

- Internal: two pieces of the event-log reading that were written out in several places (which events count as a unit's
  last decision; pulling the addresses out of a record) each have one definition now. No change in behaviour.

## 1.17.14

- Internal: the 12-hour retry gap for the ASN data download is one named value instead of a number written in two places,
  and a test ties the "12 hours" in the panel text to it. No change in behaviour.

## 1.17.13

- Paths set in `config.env` (`SAYAC_FILE`, `CSF_VAR`, `CSF_CONF`, `DENY_FILE`, `LOG_FILE`) are now honoured everywhere. The
  tools in `tools/` each had their own built-in default, and two panel endpoints had the path written in: on a server where
  the state directory or a CSF path was moved, a tool run by hand (the ban leak check, a list refresh) and those endpoints
  looked at the default location instead. They now read the same file as the engine.

## 1.17.12

- Wording: four phrases were written differently in notifications and in the panel (the subject of the block / range ban
  email, the names of the "state directory not writable" and "DNS lookups failing" problems, the range in a rejected
  setting). They now read the same in both places, in both languages.

## 1.17.11

- The ports written under each service in the "what to close" picker, and the UDP ports the panel requires before it calls a
  service closed, now come from the engine's own service table. The panel kept its own copy of both, so the picker could show
  ports other than the ones a ban actually writes.

## 1.17.10

- An address that is in more than one rented-server list (one list inside another, or two lists that overlap): every list is
  now taken into account. Membership was answered in three places, each returning a single list, and not the same one: the
  IP card named the first list in the configured order, the range card the list with the widest range. If the list named
  closed only some ports while the other closed everything, the card showed the weaker rule, and a violation on a service
  that only the second list closes was counted as "service open". Now the IP card lists each covering list with its own
  rule, the strongest first; the range card names the strongest; counting and the "violation under a ban" decision ask
  whether any covering list closes the service. The order of the lists no longer changes the answer.

## 1.17.9

- Temporary bans with a port list (`csf -td IP … -p 80,443;udp`): each port carries its own protocol, as CSF applies it (TCP
  unless the port says otherwise). The state shown for such a ban (lists, IP card, the rule text "closed: …") took the whole
  field as TCP ports, so a ban that closes UDP 443 was shown as closing a TCP port named "443;udp". The ban leak check
  already read it correctly; a test now compares the two readers on the same files, port by port.

## 1.17.8

- Ban leak check (`tools/ban-leak.sh`): requests are matched by protocol. A request logged as `HTTP/3` came over UDP 443;
  the check treated every request as TCP. So an HTTP/3 request under a ban that closes only TCP 80/443 was reported as a
  leak although UDP was never closed, and one under a ban that does close UDP 443 (a partial ban, a temporary ban, a
  rented-server list or provider rule, CSF's port list) was not reported at all. Port lists are now read with their
  protocol, and the example line of an HTTP/3 leak says "UDP 443".

## 1.17.7

- Temporary allows with a port list (`csf -ta IP … -p 22,53;udp`): each port carries its own protocol, as CSF applies it (TCP
  unless the port says otherwise). The panel read the first protocol in the list as the protocol of every port, so the IP card
  showed "udp 22, 53" for an allow that opens TCP 22 and UDP 53. The rented-server rule and ban protection already read it
  correctly; a test now compares the two readers on the same files.

## 1.17.6

- Provider lists: RIPEstat is asked only during a run. A panel action that re-checks the rules (allowing an address, saving a
  provider) could also start the query when a record was due, and then waited for the network before answering. A provider
  added from the panel gets its list from the ASN data at once; its completion is asked on the next run.

## 1.17.5

- Settings → Sources → Refresh: the RIPEstat completion of provider lists has its own row. In 1.17.4 it was written into the
  ASN data row, so one row spoke for two sources: the time RIPEstat was last asked was not shown, how often it is asked was
  fixed, and a failure was not reported. The row now has the same columns as every other source: how often it is asked
  (`ASN_RIPE_DAYS`, default 1), when a failure is reported (`ASN_RIPE_FAIL_DAYS`, default 3; email, Slack and History, and
  "recovered" afterwards, like the other sources), its current state (providers asked, last query, addresses added and left
  out, which providers got no answer) and its own "Refresh now". The ASN data row shows only the downloaded file.

## 1.17.4

- Provider ban: provider lists are completed with RIPEstat (`ASN_RIPE`, on by default; Settings → Sources). The ASN table the
  lists are built from can go weeks without an update at its source, so addresses a provider started announcing in the meantime
  were missing from its list. Once a day the prefixes each banned provider announces are asked from RIPEstat, and the addresses
  the ASN table assigns to no provider are added. An address the table assigns to another provider is never added; the refresh
  table shows how many were added and how many were left out. When RIPEstat does not answer, the previous answer is used.
- Settings → Sources: the ASN data row and the Providers tab show when the source last changed the file, next to when it was
  downloaded. "Downloaded today" said nothing about how old the data was.
- A banned provider's detail window and impact measurement use the address list the rule is applied with (they read the ASN table
  before, which no longer holds every address of the list).

## 1.17.3

- Leak check (`tools/ban-leak.sh`): a request from a banned provider's range was reported under "rented-server list", since
  both use the same address sets. The report now says "provider ban", or names both when a set holds lists and providers
  that share one rule.
- History: a list of provider codes in an event's text ("AS1,AS2,…") could wrap in the middle of a code. Codes no longer
  break, and the list is spaced.

## 1.17.2

- Rented-server lists: the address lists of banned providers were counted as rented-server lists wherever the lists' status is
  read — the layer's "last download" time and failed-list count, the refresh table, the weekly summary's list line, the
  "could not be downloaded" notification, and the hourly retry after a failed download. They are counted as lists no more.
- Provider ban: when the provider lists cannot be built from the ASN data (perl or `tools/asn-cidr.pl` missing), the log says so
  with the exit code, once a day. Only "the ASN data has no ranges for this provider" was logged before.

## 1.17.1

- Providers tab: the "Rented-server lists" layer counted the addresses of banned providers as well, since both use the same
  address set. It now counts only the ranges of the rented-server lists.
- History: provider-ban events written by a scheduled run (taking over the codes from CSF, moving them to the plugin's rule)
  said "by root". They carry a name only when someone started the change from the panel.
- IP card: the data source line said "CSF data" for the provider even when it came from the ASN data the plugin downloads
  itself. It now names that source.

## 1.17.0

- Provider ban: applied with the plugin's own rule instead of CSF's `CC_DENY` / `CC_DENY_PORTS`, and every provider has a rule of
  its own — selected services, everything, or everything except the selected services — changed from its row with the window the
  rented-server lists use. The single port list shared by all providers is gone. The rule cuts only new connections coming from
  the provider, so connections this server opens to it (backups, APIs, outgoing mail) keep working even with "everything"; with
  CSF's `CC_DENY` they were cut too.
- Moving existing bans: the old settings in `config.env` are converted on update (`tools/migrate-1.17.sh`, a backup is kept as
  `config.env.pre-1.17`), and provider codes found in CSF's `CC_DENY` / `CC_DENY_PORTS` — written by an earlier version or by
  hand — are taken over with the same rule. A code is removed from the CSF settings only after the plugin's rule for that provider
  is in place and its address set is filled, with one `csf -r`; country codes are not touched, and a port list an earlier version
  had written is put back to what it was. Saving a provider change no longer reloads CSF.
- The ASN table is now downloaded by the plugin itself into its own directory (it used to have lfd download CSF's copy, restarting
  lfd for it). An incomplete, wrongly formatted or much smaller download is not accepted and the previous data stays.
- The provider ban needs `ipset`. On a server without it nothing is taken over: provider codes in the CSF settings stay there,
  CSF keeps applying them, the panel shows them as banned and the Providers tab says the plugin's rule cannot be applied.
- Removed settings: `ASN_ALL`, `ASN_MODE`, `ASN_TCP`, `ASN_UDP` (`ASN_LIST` holds every banned provider; a provider's rule is in
  `CLOUD_MODES` under the name `as<number>`, Web when none is saved). A rule may carry up to 50 extra ports (was 15).
- Fixed: a rented-server list with an "everything except" rule was written as "closed: port exc-22" in the state badges; the
  status output read a rule saved for a list with the caller's separator and could fall back to the default ports.

## 1.16.77

- Rented-server lists: the rule is back sooner after CSF reloads its firewall (`csf -r`). The sets are now built in one pass and
  loaded with a single ipset call; before, every set read, sorted and loaded its lists on its own, which took several seconds when
  the lists had different rules. The sets and rules are the same as before.
- New tools, not used by the plugin yet (groundwork for applying provider bans with the plugin's own rule): `tools/asn-data.sh`
  downloads the ASN table (the file CSF uses) into the plugin's directory and keeps the previous copy when a download is
  incomplete, in another format or much smaller; `tools/asn-cidr.pl` turns it into a provider's IPv4 and IPv6 range lists.
  `tools/cloud-ban.sh` accepts a provider as a list source (`name|asn:NUMBER`).

## 1.16.76

- Settings: the tables under Sources and refresh (owner lookup, refresh) and Server (record keeping) switch to the stacked layout
  below 1000 px of panel width, like the ban rules table; in between (a window of about 1120 px with the WHM menu open) the first
  column was squeezed to one letter per line.

## 1.16.75

- IP card: an address that lfd ignores through CC_IGNORE or the relay host list now says so (the "ignored by lfd" row, the result
  sentence and the plain-text lookup); before, only csf.ignore, GLOBAL_IGNORE and csf.rignore were shown there while the Things to
  check row already named all of them.
- The note of an allow given from the panel is kept on every kind of csf.allow line; before, it was dropped on lines the fast
  reader does not handle (several addresses on one line).
- "Now" chips in the lists (Watched, Things to check, History, Active bans): a block covered by a provider ban, a country ban or
  a rented-server list now says so; before, with more than one code in the list, the page lists showed "not banned" while the
  card of the same block showed "partly banned".
- IP card, block row: when a block has both a partial ban and a full ban, the row names the full ban and adds the partial one as
  a note; before it showed only the partial ban while the result sentence said "fully banned".
- Ban rules table: on medium widths (for example a ~1100 px window with the WHM menu open) the controls of the four columns
  overlapped; the table now switches to the stacked layout below 1000 px.
- Range card: the provider line of the addresses shows the country with its name, like the card header.
- Command line: an option that belongs to another command (`--states`, `--ttl`, `--mode` …) given on its own no longer starts a
  normal run; it prints the option and the usage list (exit 2).

## 1.16.74

- Attempted accounts and web targets: notifications now pick the web targets the way the panel does (most requests first across
  all ModSecurity rules); before, with no rule number in the ban reason, the email could list different targets than the panel row.
- The source detail (provider, rented-server list, allowed service, country) shows the attempts of every address in its table;
  before, an address that was on no other list showed none.
- The ban window of a single IP no longer counts the logged attempts of an allowed address (same rule as the range ban window).
- Things to check: the permanent / temporary split of a suspicious unit follows the History row (only where both kinds are counted
  together) and names the counting path.
- IP card: the result sentence includes the extra ports of the address's own partial ban.
- Open-service notification: extra ports are written as in the panel ("UDP 443", not "port 443/udp"); the request breakdown in
  Measure impact says "port 443" like everywhere else.

## 1.16.73 — 2026-12-10

- Time left on a temporary ban or allow is counted against the server clock
  at the moment the screen is drawn, everywhere. A list row used to show the
  number from when the status was fetched while the "Now" chip beside it
  counted live, and some cells used the browser's clock.
- One wording per state: "banned permanently", "banned temporarily" and
  "not banned" read the same in a table cell, on a card row and in the "Now"
  chip (English had two word orders, Turkish two forms of "not banned").
- Range card: an address closed by a narrower range ban inside the range
  names that ban, as the IP card does.
- Source details: the "Now" column follows the state record of the address
  and no longer falls back to the panel's own guess when the record says
  the address is not banned.

## 1.16.72 — 2026-12-10

- Dates and times are written one way. A moment reads "05.12 14:20" (English
  "Dec 5, 14:20") and a day "Dec 5, 2026" on every screen: the end of a mute
  on the IP card (was a raw 2026-12-17), the day a line drops off "To
  review" (had no year), the times in "Measure impact" (were day.month in
  English too), the ban history of an IP and "last ban" on a range card.
- "In force since" of a violation under a ban shows day and time in the panel
  as it does in the notification.
- The plain-text lookup writes the watch and mute days in the same format as
  the status summary.

## 1.16.71 — 2026-12-10

- A repeat ban (PERMBLOCK) reason recorded by an older version ("in the last
  72 hour(s)") is shown with today's duration format ("in the last 3 d"), in
  the panel and in notifications. The same sentence no longer reads two ways
  on one screen.

## 1.16.70 — 2026-12-10

- A ban reason reads the same wherever it is shown. The provider's ban list
  and the source detail in "Measure impact", the "most frequent reason" of a
  provider, the note of a ban line the plugin did not write and the CSF port
  line all go through one rule: no leftover address, country, counter, CSF
  date or "lfd:" prefix, and no cut-off text.
- A repeat ban (PERMBLOCK) read straight from csf.deny shows the same
  sentence as the one recorded in History ("in the last …, at least N temp
  bans, made permanent") instead of only "Repeat ban (PERMBLOCK)".
- Notifications name the service of a ban like the panel: a ban without a
  recorded reason is "reason not recorded" and a manual single ban is
  "manual ban"; both were "other".
- The "open service" count attributes a repeat ban to the service of the
  earlier temp ban, as the range card does. Before, the same range could show
  "repeat offender" in one place and the service in the other.
- The ban history in "Measure impact" counts a repeat ban under its known
  service.
- A grouped History row no longer shows the reason of its first event as if
  it applied to the whole group.

## 1.16.69 — 2026-12-10

- The "open service" notification for a range wider than a /24 names its
  owner the way the panel does: the provider when every known block in the
  range belongs to one, otherwise "at least N providers" with their names.
  Before, the first block decided.
- A "To check" row whose owner is known only from the event shows it with
  the same badge and short name as every other owner cell.
- A grouped History row no longer shows the owner of its first event as if
  it were the owner of the whole group.

## 1.16.68 — 2026-12-10

- The owner of a range wider than a /24 is the same everywhere. Notification
  emails, Slack messages and the event record now take it from the addresses
  that were counted, as the panel does: one provider when all of them belong
  to it, otherwise every provider with its number of addresses, largest
  first. Before, the first address decided. Each address line of such a
  notification also carries its own provider.
- Sorting and searching a list by owner use the owner the row shows. Before,
  a wide range was sorted and searched by the owner of its first block.
- The IP card names one provider: the title, the "Provider" row and the
  provider actions read it from the same place (the card's own lookup, then
  the owner map).
- "Measure impact" history for a provider counts an address of a wide range
  under that address's own provider.
- The provider's country in the port-list rows follows the same rule as the
  other provider rows (shown only when all its known blocks are in one
  country).

## 1.16.67 — 2026-12-09

- An allow entry reads the same everywhere it is shown. The IP card, the
  notification emails, Slack messages and the terminal lookup now use the
  short form the range card and the ban windows already used: an allowed
  service appears by its name ("the allowed service Google · common
  (66.249.64.0/19)") and the include path is left out.
- "To check" rows for an allowed or ignored address list what the address
  tried in the logs (first three accounts, "and N more"), as the
  notification email already did. Before, only the server's own address
  had this line.
- Dates in notification emails, Slack messages and terminal output follow
  the panel's format for the selected language (English: "Oct 5, 14:20"),
  with the year added for entries from another year.
- The terminal lookup shortens the provider name the same way emails do.

## 1.16.66 — 2026-12-08

- Rows that list what an address tried (IP tables in the panel, notification
  emails and Slack messages) show the first three accounts per service
  followed by "and N more". The full list stays on the IP card under
  Attempts; when a service has more entries than the card keeps, the card
  and the terminal lookup say how many more there are.

## 1.16.65 — 2026-12-08

- A provider's country follows one rule everywhere: the list of providers
  that own a wide range (range card heading, ban window) and the owner of
  the addresses counted on a row no longer show a country when the
  provider's known blocks are registered in different countries. The same
  network could appear without a country on its list row and with one on
  its card.

## 1.16.64 — 2026-12-08

- Fix: failed mail-reading logins (IMAP / POP) could be counted twice.
  When POP3D_LOG and IMAPD_LOG point to the same file, some code paths
  read that log twice, so the same account showed twice as many failed
  logins after one rebuild of the attempts cache and the correct number
  after the next.
- Ban window, "Everything" mode: when violations are spread over three or
  more services (so no narrower ban is suggested) the window still lists
  the services with violations and, on its own line, the services tried
  in the logs. Before, that information only appeared after switching to
  "Selected services".
- A provider's country: a country belongs to a block, not to a provider.
  Provider rows and the provider card now show a country only when every
  known block of that provider is in the same country; the same provider
  could show three different countries in three places. The owner cell of
  a wide range follows the same rule for the IPs it counts.
- History: the owner of a wide range is taken from the IPs of the event
  when their blocks are not in the owner map (the same network could read
  "at least 2 providers" in History and a single provider in To review).
- Range card, IP table: the state uses the common wording ("permanently
  banned", "temp banned · … left") instead of its own.
- Wording fix in the single-IP suggestion (Turkish).

## 1.16.63 — 2026-12-08

- Failed logins found in the logs are no longer counted as violations. A
  violation is an IP that lfd banned; an IP that stayed below the lfd
  trigger and was never banned does not enter the "violated services"
  counts or the IP table of a range. The ban window shows the two
  separately: the services in the ban reasons, and on its own line the
  services tried in the logs ("not a ban reason"). Both are pre-selected,
  and when there is no ban reason the suggestion comes from the log
  attempts.
- Fixed: the mail service of a log attempt (sending or reading) was lost
  whenever ModSecurity or cPanel log lines were read after the mail log,
  so the ban window had nothing to suggest for an IP that only tried mail
  logins.
- Range card, range wider than /24: the providers of the IPs in the table
  are shown above it, each with its number of IPs. The card title shows
  who owns the range, which can differ from who the offending IPs belong
  to.
- Rule count table: no stray separator at the end of a row in the narrow
  layout; the provider being counted in a network (/16) is shown without
  a country tag.

## 1.16.62 — 2026-12-07

- Owner of a range wider than /24 (announced range, /16, wide network) in
  every list and in History: it comes from the IPs the row counted. When
  they are from one provider only that provider is shown; when they are from
  several, every provider is listed with its number of IPs. Without IPs, a
  range whose known blocks belong to one provider shows it, otherwise "at
  least N providers". The owner used to be the owner of the range's first
  /24 block: a /16 whose ten offending IPs were all from one provider showed
  another provider that announces a different part of the network. A range
  whose first block was unknown showed no owner at all.
- Rule count on the range card and in the level rows of the IP card is a
  small table instead of one long sentence: what is counted, count /
  threshold, separate sub-units / threshold, and what happens when the
  threshold is reached; rows that reached it are bold. For a /16 the provider
  the count is for is named.
- Allow records read the same everywhere and are all listed: the ban window
  named only the first of several allowed addresses inside a range, and the
  range card printed the raw file path and internal list name.
- After an update the list of failed logins is rebuilt at once when it is
  still in the old format; the ban window's suggestion could stay empty for
  up to two hours after updating to 1.16.61.
- Range card heading says "at least N providers": the number only covers the
  blocks whose owner is known.

## 1.16.61 — 2026-12-07

- Review list: a "Violation under ban" row stays for the whole review period,
  as its drop date says. A temporary single ban that ended (lfd's ban runs
  out) still counts from the ban history; the row used to disappear when the
  temporary ban ended. The event and its notification are unchanged (they
  are written once, when the ban is seen).
- Which services an address violated has one answer, used by the ban window
  of an IP, the ban window of a range and the range card: the ban reasons
  plus the failed logins found in the logs (mail, SSH, FTP, cPanel, web). An
  IP that lfd never banned because it stayed under lfd's threshold showed
  its mail attempts on the IP card while the ban window said "no violation
  reasons are recorded", and was missing from the range card's IP list.
  Mail attempts record whether they came through sending (SMTP, Exim) or
  reading (IMAP/POP, Dovecot).
- Temporary files: each run works inside one directory of its own
  (`/tmp/csf_autogroup.XXXXXXXX`, set as `TMPDIR`), so everything the engine
  and its tools create lands there and is removed with it when the run ends,
  however it ends. A directory opened inside a command substitution that
  calls a function was still left in /tmp after 1.16.59. If a run is killed
  outright, the next run removes what it left (older than two hours), and
  also the state directories earlier versions leaked.
- History: a suspicious range or automatic range ban shows the "N permanent ·
  M temporary" split only when the counting path counts both kinds, as the
  email and Slack text does; other paths already name the kind ("0
  permanent · 5 temporary · counted by: spread-out temp bans" was shown).

## 1.16.60 — 2026-12-07

- In a measure impact table a service name that wraps onto two lines stays
  aligned with the column; text links are aligned like the text around them
  everywhere in the panel.
- `AG_PROF=1` now prints step times for `--asn-impact` as well (preparation,
  archived web logs, other services, web logs).
- Measure impact: when no web request came, the web is named once, in the
  "no traffic" line under the service table; the separate Web heading and
  its "no requests" sentence are gone (the heading stays when it has the
  ban check under it).
- Measure impact: the introduction, the waiting message and the note under
  the result name every service that is measured (web, mail, FTP, cPanel,
  SSH); they still said web logs only.
- Provider ranking: the most frequent ban reason no longer ends with CSF's
  date ("… - Mon Dec  7 12:00:26 2026") when it comes from a temporary ban
  in the ban history; ban reasons shown in the panel drop that date
  everywhere.
- Lists sorted by owner follow the owner's name as shown (with Turkish letter
  order); they were sorted by the AS number as text. Owners not yet known
  come last.
- IP card: an IP's own temporary ban (lfd's or one set from the panel) offers
  "Make permanent" and "Change duration" next to "Remove ban", as its menu
  does; the card offered only "Remove ban".

## 1.16.59 — 2026-12-07

- **Measure impact** covers every service, not only the web. It reads the
  mail, FTP, cPanel and SSH logs of the last 24 hours for the same addresses
  and starts with one row per service: entries and IPs, successful entries,
  what the ban does to that service (cut, failures only, stays open, closed)
  and entries from allowed addresses. The web details follow as before; the
  other services open from their name (incoming mail shows sender domain →
  recipient domain, the logins show the accounts) with their addresses and
  state now. Before, only web requests were measured, so successful mail or
  logins that a ban would cut were not visible.
- Provider ban, port list: when a provider on the port list hits a service the
  list does not close, it is said on that provider's row (service, number of
  IPs, the addresses), both in the provider ban card and in *Banned providers*.
  The shared list card suggests adding the service only when two or more
  providers hit it, with the number of providers and IPs. Before, one IP from
  one provider made the card suggest closing the service for every provider
  on the list.
- Fixed: every **Measure impact**, source details window and refresh after an
  action left a temporary directory (about 3 MB) in `/tmp`. The state data
  was prepared in a subshell, and only the main shell cleaned up on exit.
  Now each temporary directory is removed by the process that created it.
  Directories left by earlier versions are not removed automatically. They
  hold the files `alw`, `ims` and `tb`; as root,
  `find /tmp -maxdepth 1 -type d -name 'tmp.*' -user root -mmin +60 -exec test -f '{}/ims' -a -f '{}/tb' -a -f '{}/alw' \; -print -exec rm -rf '{}' +`
  removes the ones older than an hour.

## 1.16.58 — 2026-12-07

- On a phone, a range ban with no date (an external line without a date in
  its comment) no longer shows a lone "—" under the owner.

## 1.16.57 — 2026-12-06

- *Active bans* lists every range ban in CSF, not only the plugin's own.
  Range lines added by hand or by another tool (`csf.deny`, and temp range
  bans in the temp list) show as *external*, with their note, the
  *do not delete* mark and the time left for temp ones, under their own
  filter. They can be removed from **⋯**. Before, these lines were in none of
  the lists, so there was nothing to remove them from.
- The "Now" badge of a temp ban says only "banned temporarily"; the time
  left is plain text under it. Before, the whole sentence was inside the
  badge and grew to three lines in a narrow column.
- Every paged list has a "Per page" choice (5, 10, 20, 50) on its page bar,
  remembered per list in this browser. The default comes from where the list
  sits: full-page lists (History, settings history) 20, main-column lists
  (To check, Active bans, Watched, provider ranking) 10, side cards 5,
  tables inside cards and windows 10. Before, each list had its own fixed
  number (3 to 20), so two cards side by side showed 5 and 10 rows.
- A ban whose whole range is inside a rented-server list or a port-list
  provider ban that closes only some ports is tagged with that rule (for
  example "in a rented-server list · closed: Web"). Removing the ban would
  open the other ports. Bans inside a rented-server list set to *Everything*
  are counted as covered, like those inside a provider ban.
- The status check of which list or provider ban covers each range ban is
  faster: it searches the sorted ranges instead of walking every range of
  every list.

## 1.16.56 — 2026-12-06

- The "Now" badge of a watched block inside a wider ban ("104.28.0.0/16
  banned, inside") wraps onto a second line in its column and grows with it;
  before, the words ran out of the badge and were cut off.

## 1.16.55 — 2026-12-06

- The panel opens much faster: the decisions (To check, Watched, provider
  counts and rankings, activity chart, run history) are worked out once per
  run and saved (`karar.json` in the state directory), instead of on every
  page load. Bans, allows, muted addresses and the state of each address are
  still read fresh on every load. Any command that changes the plugin's files
  deletes the saved decisions first, so the next load works them out again.
  On a copy of a live server the status went from about 16 to about 3.5
  seconds; the output is the same.
- Range bans in the Active range bans list (opened row): the "Now" column of
  the IP table wraps instead of running out of the card.
- Range bans that the plugin did not write (lines added to `csf.deny` by
  hand or by another tool, lfd's temporary range bans) now get "Remove ban"
  in every menu and card, at every width. Before, the card of such a range
  had no action at all.
- The range card and the IP card show the comment and date of the
  `csf.deny` line that bans the range (for example why it was added), not
  only "banned permanently (line not added by the plugin)".
- The "Now" heading of the IP and range cards carries the state chip
  (banned, partly banned, allowed, not banned), the same chip the lists use.
- A watched block inside a wider permanent ban says that the watch has no
  effect while the ban stands, and offers only "Stop watching" (it said the
  repeat rule would apply on the next automatic temporary ban).
- Watched list on phones: the start date has its own line; next to the days
  left it did not fit and was cut off on the left. Owner names cut in narrow
  columns end with "…".
- New interface test rule: no text is cut by its box (also on the left),
  except with "…".

## 1.16.54 — 2026-12-06

- Faster runs, panel and IP card when several counting paths are on. Several
  checks compared every IP (or every block) with every range ban, every
  allow-list entry or every country / provider range, one by one. The time
  grew with the square of the data: on one server turning on the spread-out
  and same-time paths at the upper levels took a run from 2 to 10 seconds
  and the panel to 15 seconds. These checks now look only at the ranges in
  the same /8 (indexed once per change) or answer all IPs in one pass. The
  output is unchanged (compared on a copy of a live server); on that copy
  the IP card query went from 9.5 to about 6 seconds.
- New test `tests/olcek`: the status, the IP card query and a dry run are
  timed on the same data at 1× and 3× size; a step that grows faster than
  the data fails the test. A second check rejects new full-table loops in
  functions that run once per item.

## 1.16.53 — 2026-12-05

- Fixed: a scheduled run that started while a panel action held the lock
  (actions take 10–15 seconds with `csf -r`) was skipped ("previous run still
  in progress") and the next run came 15 minutes later. A scheduled run now
  waits up to 90 seconds for the lock; a run started by hand still says
  "busy" at once.
- Settings: after Save the "unsaved changes" bar went away only when the next
  status read finished (8–20 seconds on a busy server). The saved values are
  now shown at once; the bar says "Saving…" while the save runs.
- Dry run: the raw output no longer shows "No such file or directory" lines
  for status files that only exist after a failure (mail.err, slack.err,
  dns.end). The redirections were in the wrong order.
- `AG_PROF=1 csf-autogroup lookup IP` now shows how long each step of the IP
  card query takes.
- Faster panel status when several counting paths are on at the upper levels:
  the spread-out path's ban list is built once per period (it was rebuilt for
  every level), the country / provider ranges are read once per request, and
  the watched list reads the event log once instead of twice per watched unit.
  The output is unchanged (compared on a copy of a live server).

## 1.16.52 — 2026-12-05

- Fixed: the run read `csf.deny` and `csf.tempban` without CSF's own file lock.
  CSF and lfd rewrite these files in place under that lock (empty first, then
  write), so a run that read at that moment saw bans missing. On a real CSF
  this produced a false "automatic ban removed outside the plugin" notice,
  put the block under watch and closed its permanent bans in the ban history;
  the clean-up of removed manual bans could also delete a manual ban's restore
  copy and its exception allows. The run now reads these files under CSF's
  shared lock (as the panel and `ip_info` do since 1.16.49).
- Fixed: a block that only reports (block rule set to "report") was counted
  again by an announced range or network that also only reports, so the same
  IPs appeared in two notices. A reporting block is now left out of an upper
  level that reports, and still counted when the upper level bans (the same
  rule as announced range → network since 1.16.51).
- Ban rules note: "csf.deny is full or nearly full" (it said "nearly full"
  even when the list was at its limit).

## 1.16.51 — 2026-12-05

- Ban rules: each counting path now says what it counts under its column name,
  and a path that is off still shows its sentence ("… off. If it were on: …")
  in the summary. Before, a disabled path only said "off", and on a wide
  screen not even that, so its purpose could not be read anywhere.
- Ban rules: each summary sentence starts with the name of the path it
  describes.
- Settings that would cancel each other out can no longer be saved (panel,
  `--config set` and dry runs with `--set` check the same table):
  - the "any kind" path's threshold can't be lower than another enabled path's
    at the same level, and the spread-out threshold can't be lower than the
    same-time one (the wider path would always act first and the other
    path's rule would never apply);
  - an automatic temp ban must be shorter than its watch period when
    "make permanent on repeat" is on;
  - an automatic ban at the prefix / network / wide-network level needs at
    least two sub-units, and can't ask for more sub-units than the unit has;
  - the event log must be kept at least as long as the counted periods.
- Fixed: when an announced range only reported (did not ban) and the network
  level above it was set to ban, the network was never banned: the range's
  single bans were left out of the network count whatever the range did.
  Now they are left out only when the lower level decides at least as
  strongly as the upper one.
- Fixed: an old block ban removed automatically came back on the next run,
  banned again by the same old single bans still inside it. After an
  automatic removal the block needs a new single ban first (as after a temp
  ban ends). Manual removal is unchanged.
- Fixed: the same-time path re-banned a block whose temp ban had just ended,
  using single bans that were already counted and were still running, and
  could then make it permanent as a repeat. It now needs a new single ban
  since its last decision, like the other paths.
- Prefix, network and wide-network levels now try their paths in the same
  order as the block level: on a tie the more specific path wins (before,
  "any kind" won every tie).

## 1.16.50 — 2026-12-05

- Fixed: an IP or range card could offer the wrong actions. The card's verdict
  comes from a fresh query, but its actions and list rows came from the page's
  last status, which can be older (the page does not poll while the tab is
  hidden). A range banned by a run in the meantime showed "the whole range is
  banned" next to "Ban block", without "Unban". When the card's record and the
  page disagree about the plugin's own ban, the card now refreshes the page
  status first (actions wait meanwhile), and open cards follow every new
  status.
- Fixed: `ip_info` counted every commented temporary ban as placed by lfd. lfd
  writes its temporary bans as `lfd - <reason>`; only those are now `lfd`, the
  plugin's own lines are `plugin`, anything else is `other`.

## 1.16.49 — 2026-12-05

- Fixed: a temporarily banned IP could be reported as "not banned" by
  `ip_info`, `tempban_check`, the IP card or History's "Now" notes. CSF and lfd
  rewrite `csf.tempban`, `csf.deny`, `csf.allow` and `csf.tempallow` in
  place (lock, empty, write back); a reader that did not take their lock could
  see the file empty for that moment. Read-only calls now take CSF's shared
  lock and read one consistent copy. If CSF holds the file for more than 5
  seconds, `ip_info` says so (`complete:false`, gap `csf_busy`).

## 1.16.48 — 2026-12-05

- `AG_PROF=1 csf-autogroup ip-info IP` prints how long each step of building
  the state record takes (pending files, allow lists, country / provider /
  rented-server / blocklist ranges, Imunify360 rules). The same preparation is
  used by `ip_info`, History's "Now" notes and Measure impact; on some servers
  it takes several seconds and this shows where.

## 1.16.47 — 2026-12-05

- New read-only call for other tools: `api.php?a=ip_info&ip=…` says what
  blocks an IP right now (range ban, single ban, temporary ban, country or
  provider ban, rented-server list, blocklist, Imunify360), who placed it, its
  comment, and whether an allow entry lets the IP through anyway. It comes
  from the same state record as the IP card. Made for the WHMCS self-service
  unblock module, which asks only when it opens a support ticket (see
  README, "What blocks an IP").

## 1.16.46 — 2026-12-05

- The Terms glossary is shorter: each entry says what the term is in one or
  two sentences (about half the text). Setting names, defaults and how
  things work are left to the hints next to the settings, which already say
  them. The "Team Cymru" entry is now "Owner lookups" and names both sources
  (Team Cymru, RIPEstat).

## 1.16.45 — 2026-12-05

- A downloaded list (rented-server list or allowed service) now says how
  many of its ranges were not taken because they are wider than the limit
  (/10 for rented-server lists, /16 for allowed services, /12 for
  Microsoft 365). They used to be dropped without a word.

## 1.16.44 — 2026-12-05

- lfd's network-ban line ("(NETBLOCK) a.b.c.0/24 … *Blocked in csf*") is no
  longer read as a single-IP ban of the network address. If that address was
  in the allow list, Review showed a false "Ban not working" row for it. All
  lfd log lines (time, message, banned address) are now read by one parser.
- Ban reasons that contain quotes or braces show correctly on the range
  card: the quote was escaped twice ("\\\"") and a brace could cut the
  next IP off the event. All readers of the IPs in the event log now use one
  parser.
- Imunify360's allow list is read page by page. Only the first 1,000
  entries were read before, and the rest silently dropped (the list counts
  in ban decisions). The block list no longer stops after the first page
  when Imunify360 does not report a total.

## 1.16.43 — 2026-12-04

- Durations are written one way everywhere ("1 day", "3 days", "1 h 30 min",
  "15 min"). The repeat-ban (PERMBLOCK) reason, the spread-out rule's period,
  the run interval in the weekly summary, the Imunify360 refresh line, lfd's
  network-ban window and the Slack batching note used to write
  "24 hours" / "72 hours" / "every 15 minutes" next to "1 day" / "15 min"
  elsewhere on the same screen.
- The IP card's Attempts section and the range card's ban window say when the
  attempts were read from the logs (the panel uses a cache up to 2 hours
  old). The Imunify360 tab says when its list was fetched.

## 1.16.42 — 2026-12-04

- A provider offers the same actions everywhere: its card, the Banned
  providers rows, the rankings on the Overview (all three tabs) and the
  provider row of the IP card. Rows now have the item menu (⋯). A banned
  provider can switch between "everything" and the port list, change the
  shared port list or be taken off the list from any of these; a provider
  whose bans all sit in a rented-server list can change that list's rule.
  Before, the Banned providers rows had no actions, the IP card only linked
  to the Providers tab, and the port list could only be changed there.
- The provider card shows its own provider-ban records (added, rule changed,
  removed) under History.
- Every provider list shows the "Now" chip, including the Imunify360 tab and
  the Banned providers card (which shows the rule next to it, like Active
  range bans).
- The provider-ban box on the Providers tab turns to a warning when CSF's ASN
  data has stopped refreshing, and the CSF blocklists box when a list fails
  to download; before, only unloaded sets or a missing list file did.

## 1.16.41 — 2026-12-04

- A "suspicious block / range / network" report now counts the same way as
  the automatic ban of that unit: the log line, email, Slack and History say
  which bans the rule counted ("5 different IPs temp-banned within 72 hours
  (not at the same time)", "3 permanent single bans") instead of always
  "N IPs (x permanent, y temp)". History shows the spread-out rule's period on
  report rows too, as it already did on ban rows.
- The number of sub-units in a range / network / wide-network report or ban
  is the number the rule counted (blocks, sub-units, networks), not the number
  of `/24`s among the IPs. A network report could say "5 distinct blocks"
  while the rule had counted 2 announced ranges.
- Before an automatic range / network ban, the allow-list check (CC_IGNORE,
  CC_ALLOW, csf.rignore) asks about the IPs the rule counted. It used to ask
  about the range's permanent singles only, so with the "at the same time" or
  "spread-out" rule the temp-banned IPs were never checked.
- Owners of blocks close to a range / network threshold are looked up before
  counting for every enabled rule cell (any path, wide networks too). It used
  to look only at the "any type" path's thresholds, so with a lower threshold
  on another path a new network was counted before its owner was known.

## 1.16.40 — 2026-12-04

- An enabled CSF blocklist that lfd can't download is reported like the other
  sources (email, Slack, History, the bar on the Overview): when its file has
  not been refreshed for `BKL_FAIL_DAYS` days (default 3) after the time set on
  its line in `csf.blocklists`, or the list has no file or an empty one. lfd
  keeps the old file when a download fails, so the file's age is the time since
  the last successful download. Before, only the list's row under Providers
  said so.
- Settings → Sources and refresh → Refresh has a *CSF blocklists* row with this
  setting and the lists' state.
- Fixed: a CSF blocklist whose source refused the connection made the
  settings data invalid (curl's HTTP code "000" was written as a number with
  leading zeros), so the Settings tab did not open. Numbers in the plugin's
  JSON never start with a zero now.
- Email, Slack, History, the weekly summary and the plain-text lookup name a
  list the way the panel does: a box's own title, the built-in name ("AWS",
  not "AWS EC2"), and a built-in source's sub-list as "Google · common".
  Before, a list that could not be downloaded was reported by its internal
  name ("x-hetzner", "extra-…"), and History did not say why.
- The Overview bar, the problem row and History name a source problem once
  (before: "… not scanned: … not scanned (4 days)").

## 1.16.39 — 2026-12-04

- `--dry-run` refuses every mode that writes, restarts something or sends:
  `--config set` / `blocklist` / `netblock` / `abuse-key` / `test-mail` /
  `test-slack`, `--prov-apply` and `--digest --send` (exit 2; `--config get`
  still works). Before, `--dry-run --config set K=V` wrote `config.env`.
- `--config blocklist`, `netblock` and `abuse-key` take the run lock like
  `--config set` (exit 3 while a run is in progress): they no longer restart
  CSF or lfd in the middle of a run.
- The engine and the tools say "run as root" (exit 1) when started by another
  user, instead of failing later on a file permission.
- An invalid number of days for `--action ignore` (and `--if-older` for
  `cdn-sites.sh`) is refused (exit 2) instead of silently becoming 30 days
  (1 day).
- **Try before saving** passes non-numeric rule values (`warn`, `ban`,
  `temp`, `perm`, `csf`) to the test run; they were dropped and the test ran
  with the saved value.
- A test Slack message is recorded in the settings history like a test
  email; a failed test email or Slack message is written to the log.
- *Violation under a ban*: the `csf -r` that explains it is looked for over
  the whole Needs review period (it stopped at the last 400 runs, about four
  days with 15-minute runs).
- Record keeping: the log row shows the file's size.
- The run record names CSF's ASN data as refreshed only once lfd has
  downloaded it (the run after the restart), and as failed when lfd did not
  download it within 12 hours; before, the restart itself counted as
  refreshed.
- Texts: "provider ban" (not "ASN ban") in the log, AbuseIPDB's "reports"
  in Turkish (not the word used for the plugin's own notifications), the
  correct place to fix a list's address, no "most likely" guesses, and an
  up-to-date explanation of a block ban CSF's list limit removed. The term
  check also reads the tools and the installer.

## 1.16.38 — 2026-12-04

- Every row of the settings tables (refresh, owner lookup sources, record
  keeping) has a **How it works** note: when the source is tried, how often a
  failed fetch is tried again, and that the notification period counts from the
  first failed attempt (a 25-day refresh with a 3-day notification period was
  read as "tried every day, reported on the third").
- README: a **Files and backup** section lists what the state directory holds,
  which files cannot be rebuilt and what the plugin writes outside it; the
  uninstall steps now also remove `/opt/csf-autogroup` and the `*.autogroup.bak`
  copies of CSF files.

## 1.16.37 — 2026-12-03

- One word per idea, in the panel, the emails, Slack and the log:
  "notification" (not "alert" / "warning") for what the plugin sends, "email"
  for the channel (the Turkish texts mixed "mail" and "e-posta" on the same
  card), "test" for the dry run in Turkish ("deneme"), and "Imunify360 block
  list" for Imunify's own list (it was also called "blacklist").
- Settings that report a failed source now say where: in the selected
  notification channels and in the panel (they said "by email" though the
  notification also goes to Slack).
- The subject of an automatic ban email uses the panel's name ("block / range
  ban"), and each manual action keeps one verb from button to History (allow,
  stop muting, change ban, remove ban).
- The IP card's "Registry" row is "Kayıt kurumu" in Turkish (it was "Kayıt",
  the same word as a stored record), and the log's per-level steps are
  "steps", not "runs", in Turkish.
- The test email reports `sendmail`'s answer by name.

## 1.16.36 — 2026-12-03

- One language everywhere: the tools in `tools/`, `install.sh`, `update.sh`
  (and so the panel's update window), the `csf-autogroup` short command and the
  engine's `--help` and argument errors now follow `MSG_LANG`. Before, the tools
  always wrote Turkish (an English server got half-Turkish log lines and a
  Turkish comment in `csf.allow`) and the installer always wrote English.
- The short command reads the language each time it runs, so a language change
  in the panel applies to it at once.
- Text that the plugin reads back (the allowed-services comment in `csf.allow`,
  the header of its list file, the `csf -r` line counted for the run record) is
  recognised in both languages, including lines written by older versions.

## 1.16.35 — 2026-12-03

- The short command `csf-autogroup` knows every engine option and passes the
  options on: `status --json`, `dry-run --set …`, `action ban1 IP --ttl 3600`,
  `config get`, `events latest`, `digest --send`. Before, `status --json` quietly
  printed text and `dry-run --set` ignored the settings. `csf-autogroup help`
  lists it all.
- `csf-autogroup run` exits 3 when another run holds the lock (it used to look
  successful); a skipped cron run still exits 0.
- Every tool in `tools/` answers `--help`, and an unknown argument does nothing,
  prints the usage to standard error and exits 2 (`ban-leak.sh` used to read a
  wrong value as 24 hours).
- The engine's `--help` lists every action and `--config` sub-command (rewatch,
  expire, test-slack, abuse-key, blocklist, netblock were missing) and the exit
  code table.

## 1.16.34 — 2026-12-03

- Country bans in CSF (`CC_DENY`, `CC_DENY_PORTS`) are a read-only layer on the
  *Providers* tab: a summary tile and a card per country with its rule and the
  ranges CSF has loaded. "Details" lists the offending IPs from that country
  (from CSF's zone file) and runs *Measure impact*, which checks whether the
  ban is cutting requests. Before, a country ban only showed as one line in the
  IP card.
- *Measure impact*: the list of bans in the measured addresses no longer says
  "this provider" for a rented-server list or a country.

## 1.16.33 — 2026-12-03

- *Measure impact* for an allowed-service box speaks about the list's
  addresses, like the rented-server lists: no "what changes if banned" question
  and no "this provider" wording (it is an allow, not a ban).

## 1.16.32 — 2026-12-03

- Fix: *Measure impact* in an allowed-service box's details failed with "not a
  valid AS number". The measurement now accepts the allowed-service source and
  counts its requests as allowed.

## 1.16.31 — 2026-12-03

- **Allowed-service boxes have a Details button**, like the rented-server
  lists: it lists the IPs from that service's addresses that violated, their
  service, last record and current state. CSF allows these addresses before
  any ban, so the details say so and point to excluding an abused address.
- IP lists: an IP whose state is known and not banned says *not banned* in the
  *Now* column (it showed a dash).

## 1.16.30 — 2026-12-03

- **IP lists show each IP's current state** (*Now* column, the same wording as
  the source details table) and page by 12 like the other lists; a ban event
  with hundreds of IPs no longer opens as one long table.
- **Providers tab**: the event card uses the History row (new dot, *Now*, menu,
  IP list), and the "no longer needed bans" rows offer the item's own actions in
  their menu instead of a single *Remove ban* button.

## 1.16.29 — 2026-12-03

- **The settings history is searchable** (setting name, its label, old and new
  value, who changed it) once it is longer than a page.
- **History's grouped rows** (several clean-ups in the same minute) list each
  address on its own line with its *Now* state and its menu, like a single row.
- **Every source problem gets the Overview bar**: ASN data, owner data, the
  Imunify360 list, sites behind a CDN and the combined allowed-service file now
  show the same bar as the allowed-service and rented-server lists, with a button
  to *Settings → Sources and refresh*. Before, they were only a status chip
  whose details were in a tooltip.
- *Manual allows*: the end column is called *Allowed until* (it said *Muted
  until*).

## 1.16.28 — 2026-12-03

- **Needs review works like Active bans**: sortable column headers (repeating
  rows first, as before, until you pick a column), finding chips with the
  History filter names, and a search box once the list is longer than a page.
  *Muted* and *Manual allows* get sortable headers and a search box too.
- **Watched**: the "new" dot for units watched since your last visit, the *Now*
  column sorts, the start date shows on phones too, and going to a watched row
  from a card opens its IP list like the other lists.

## 1.16.27 — 2026-12-03

- **lfd's network ban is reported like the plugin's block bans.** A new
  `LF_NETBLOCK` ban is now sent with the run notifications (block, lfd's reason,
  owner, IPs), counted in the "since your last visit" bar, and counted as a
  block ban in the weekly summary and its "new bans" list. Before, it was only
  written to History.
- **Problems are "new" too.** A problem starting (a list or source that can't be
  refreshed, and the other health problems) gets the "new" dot in History and is
  counted in the "since your last visit" bar.
- The Providers tab's event card lists every source problem (ASN data, owner
  data, the combined allowed-service file, Imunify360 list, sites behind a CDN),
  not only the allowed-service and rented-server lists.
- Terms: a *Source not refreshing* entry names the problem badges, *Watched*
  names the "removed outside the plugin" badge, and *Skipped* covers ranges.
- The "skipped" notification names the unit's kind on each line, like the
  automatic ban notifications (`198.18.80.0/20 (range) -> …`); the plugin log no
  longer writes a second "reported" line for a skipped range on later runs of the
  same day.
- The range ban window's *Owner* line lists every owner of the range's blocks
  (the same source as the card header). Before, a range with blocks of two
  providers showed only the owner of one block inside it.
- A History ban entry with no IPs on record (an lfd network ban whose bans the
  plugin never saw) no longer says "0 IPs".

## 1.16.26 — 2026-12-03

- **A range the automatic ban can't take is listed as *Skipped*, like a block.**
  When an announced range, a network or a wider network set to ban
  automatically would cut an allowed address or contains one of this server's
  own addresses, it now gets the block's treatment: a *Skipped* row in Needs
  review, a History entry and the daily "skipped" notice (once a day). Before,
  the reason was only a line inside the level's notification and nothing was
  listed. The row's menu offers a ban of the range itself, not of a `/24`.

## 1.16.25 — 2026-12-03

- **Each rule cell that counts permanent single bans has its own period**
  (`RULE_<LEVEL>_PERM_WIN`, `RULE_<LEVEL>_ALL_WIN`; default 30 days, like the
  block's). Before, only the block's "permanent singles" cell had the setting and
  every other cell used it silently. The provider ranking and the ban history
  retention use the longest of these periods.
- Provider card: the remove / change windows name the provider by its short name,
  like the rest of the panel.

## 1.16.24 — 2026-12-03

- **Manual allows** list on the Overview: the allows given from the panel, with
  the note, who gave them and, for temporary ones, the time left; each row's menu
  removes the allow or changes a temporary allow's duration. Before, an allow was
  only visible on that IP's card.
- **Banned provider card**: remove the provider ban, or switch it between the port
  list and everything, from the card (written to the Providers tab draft as when
  adding; nothing changes until you save). The banned badge's tip no longer says
  the whole network is banned when only the port list is closed.

## 1.16.23 — 2026-12-02

- **Make permanent** on every temporary ban: automatic and manual temporary
  range bans of any width (before only the automatic `/24`) and a single IP's
  temporary ban, also one lfd added. The temporary ban is lifted once the
  permanent one is in place, so the range is no longer listed twice until the
  temporary one expires.
- Banning a single IP offers **Everything except** too (the services picked
  stay open, with the same two-way allow lines as a range ban); removing the ban
  removes them.
- **Change duration** on temporary bans and temporary allows: the new duration
  counts from now; the port, direction and note stay.
- Weekly summary card: day and hour are the same kind of field, both showing
  their default; the summary's contents are the card's lead text. Select fields
  have one width everywhere.

## 1.16.22 — 2026-12-02

- Values that were fixed in the code are settings now, each where it belongs,
  with the old value as default: the deny-list usage warning (`LIST_WARN_PCT`,
  80%; Settings → Server, the Overview card colours at the same threshold), the
  hour of the weekly summary (`DIGEST_HOUR`, 9), the Slack batch interval
  (`SLACK_BATCH_MIN`, 60 minutes; before only in config.env), owner lookups per
  run (`BACKFILL_MAX`, 50; `IMUNIFY_BACKFILL`, 200) and the repeat count of
  suspicious networks (`REPEAT16_MIN`, 3; never more than the review period).
- The last-hit record of block bans is kept for the "still being hit" period
  plus 30 days instead of a fixed 400 days.

## 1.16.21 — 2026-12-02

- **Refresh now.** Every row of Settings → Sources and refresh → the refresh
  table (rented-server lists, allowed services, CSF's ASN data, owner data,
  Imunify360 list, sites behind a CDN) has a "Refresh now" button: a run starts
  and refreshes that source as if its time had come. From the command line:
  `csf_autogroup.sh --refresh cloud|svc|geo|own|imu|cdn|bkl`.
- **Sites behind a CDN** have their own row: how often they are checked
  (`CDN_REFRESH_DAYS`, before a fixed day) and when a failing check is reported
  (`CDN_FAIL_DAYS`). The check used to stop silently when the web logs or
  `getent` were missing; the reason is now reported like any source that can't
  be refreshed.
- The resolver box of the owner sources says its default ("the server's
  resolver") when it is changed, like the other settings in the table.

## 1.16.20 — 2026-12-02

- Owner lookups have **sources you choose and order**: Team Cymru (DNS) and
  RIPEstat (HTTPS, no key). Settings → Sources and refresh → Owner lookups lists
  them; each can be enabled or disabled and moved up or down. A source that cannot
  answer (timeout, `SERVFAIL`, HTTP error) passes to the next one; "no record" is
  an answer. Before, Team Cymru was the only source: when the server's resolver
  could not reach it, announced ranges stayed unknown.
- Team Cymru lookups can use a **resolver of your choice** (`CYMRU_DNS`, e.g.
  `1.1.1.1`); the server's own DNS settings are not touched.
- The settings table shows each source's last answer or error; the IP card's
  "Data source" line names the source that answered and why an earlier one did
  not; the "owner data not refreshed" notice lists the state of the sources.
- An owner source failing is no longer reported as "DNS lookups fail" (that
  notice is about the server's DNS itself).
- Banning a provider from an IP card: the provider's name is shown in its new
  line on the Providers tab and in the save window, which also says what the
  rule closes ("closed: Web"); the ban window no longer says the whole network
  is banned when only the port list is closed.

## 1.16.19 — 2026-12-02

- Measure impact: the coverage note counts sites, not log files (a site's HTTP and
  HTTPS logs were counted as two sites), and says why a site's full 24 hours
  could not be read when its log is not archived.
- Allowed services: **360 Monitoring** (the uptime monitoring of cPanel / WHM,
  user agent monitoring360bot) is now a built-in source, like UptimeRobot,
  Pingdom and StatusCake. Its published probe list is downloaded and kept up
  to date. **ShortPixel** (image optimization; its plugin fetches images from
  the site and writes them back) is a built-in source too.
- Provider card: the provider's name is shown in the header. Before, a card
  opened from an IP card showed only the AS number when the provider had no
  listed block.
- Card headers: the IP card, the range card (every unit) and the provider
  card now build their header the same way — kind and size, country, AS badge
  and provider name. A provider card opened from an AS link in a text now
  shows the name too, and its header no longer leaves a lone "·" at a line
  end; it also has *Copy*.
- Range card header: a range whose blocks belong to several providers shows
  their country and an AS badge for each (it was empty); a range with no
  provider says so in the header (the IP card did not say it at all).
- Range card kind: a /25–/31 range, or a range that is not the announced
  range of its blocks, is called "Range" (it said "Announced range"); every
  range shows its number of addresses.

## 1.16.18 — 2026-12-02

- **One record for every problem.** Firewall problems, a deny list filling up, sources that can't be refreshed, and
  new ones — email or Slack that can't be sent, a state directory that can't be written or is almost full, runs
  skipped because the run lock is held, a missing `csf.deny` / `csf.conf`, DNS lookups that keep failing, and rules
  that can't be applied although their list is there (ban guard, rented-server list rule, block counter) — now all
  go through one record and reach the same places: a History entry when the problem starts and one when it is
  resolved (with how long it lasted), an email once a day while it lasts and one when it is resolved, Slack once
  when it starts and once when it is resolved, a marker in the status band and in *Server requirements*, and a
  line in the weekly summary. Before, firewall and list problems never reached History, "resolved" went to Slack
  only, and the new kinds above were written to the log file only. A problem that lasts a single run (lock, CSF
  file, DNS, rules) is not reported; email trouble is reported on Slack and Slack trouble by email.
- CSF state "iptables not found" is reported like the other firewall problems (it was not reported at all).
- **Source problems have their own line** in *Events and channels* (`IE_SOURCE` / `IC_SOURCE`): rented-server
  lists, allowed services, ASN data, owner data and the Imunify360 list. They were part of the run notices; when the
  new keys are not set they follow `IE_RUN` / `IC_RUN`, so nothing changes until you change them. The combined
  services file keeps its own line.
- History has a *Problems* filter.

## 1.16.17 — 2026-12-02

- **Failing lists, one rule everywhere.** Settings → Sources → Refresh now
  marks the rented-server and allowed-service rows when a list has failed for
  longer than its "Warn if it fails" period, like the ASN, owner and
  Imunify360 rows. The Providers layer card uses the same rule (before, the
  rented-server card warned on any single failed download).
- **Dry runs show failing-source notices** (rented-server lists, allowed
  services, the combined services file, ASN data, owner data, Imunify360)
  without writing events, counters or "already reported" marks.
- **Muted items.** "Change duration" and "Unmute" are offered wherever the
  item appears: the Muted list, History, the range card and the IP card.
- **"Change ban"** is offered for manual and partial range bans of any width
  from /8 to /24 (before, only /16 to /24).
- **Small fixes:** the run-time tooltip names the CSF blocklist check; the
  record-retention table shows the oldest ban-history entry; the Sources
  section marker reacts to the "Warn if it fails" settings.

## 1.16.16 — 2026-12-02

- **State directory housekeeping.** Each run now removes files that only
  grew or were left behind: expired mute entries, AbuseIPDB cache entries
  older than four times `ABUSE_CACHE_H`, the cached files of rented-server
  lists, allowed-service lists and CSF block-list probes that were removed,
  and leftovers of interrupted writes older than one hour. Dry runs delete
  nothing.
- **Slack queue.** Like the email queue, a Slack notice that could not be
  sent for 24 hours is dropped and the drop is written to the log (before,
  the queue could grow without limit while Slack was unreachable).
- **lfd network blocks in History.** If lfd blocks the same range again after
  its earlier block was removed, History records the new block too (before,
  only the first block of a range was ever recorded).

## 1.16.15 — 2026-12-02

- **Warn if it fails** for the Imunify360 list too (`IMUNIFY_FAIL_DAYS`,
  default 3 days): email, Slack, History and the Refresh table, as for the
  other sources. Before, a failed fetch was only written to the log, although
  the Imunify360 allow list is read for ban decisions. The Refresh table row
  shows the number of addresses and the last fetch.

## 1.16.14 — 2026-12-02

- Settings → Sources and refresh: one **Refresh** table instead of separate
  cards repeating the same two fields. One row per source (rented-server
  lists, allowed-service lists, CSF's ASN data, owner data), with how often it
  is refreshed, when a failure is reported, and its state now (number of
  lists, last refresh). The combined service file has its own card; its file
  and state are labelled.
- Settings → Server: one **Record keeping** table: history, run records, ban
  history and the log file each on a row with their keep time and today's
  size. The separate "State" lines are gone.
- New: **Warn if it fails** for CSF's ASN data and for owner data too
  (`GEO_FAIL_DAYS`, `OWNER_FAIL_DAYS`, default 3 days), with the same meaning
  as for the lists: when the source is still not refreshed that many days
  after its refresh time, the email, Slack, History and the Refresh table say
  so. Before, a failed ASN data refresh was only written to the log and stale
  owner data was not reported at all.
- Long setting descriptions show their first sentence; the rest opens under
  "Details".
- General: when the server has no cron line for the plugin, the run frequency
  says so instead of showing no choice selected.
- Notifications: "Preview summary" moved out of the field label; the alert
  address box lines up with its field.

## 1.16.13 — 2026-12-02

- "Temp bans at the same time" on the upper levels (announced range, network,
  wide network) now counts the largest number of singles in the unit that were
  temp-banned at the same moment, exactly as the block rule does. Before, every
  single temp-banned since the previous run was counted, so two short bans that
  never overlapped could reach a threshold of two.
- An unknown argument no longer starts a run: `csf_autogroup.sh lookup 1.2.3.4`
  or `csf_autogroup.sh dry-run` (the short command's words, typed to the engine)
  used to be ignored and a real run followed. Now the argument is named, the
  list of supported arguments is printed and nothing runs. An unknown option
  prints the same list.

## 1.16.12 — 2026-12-02

- IP card: every level row (block, announced range, network, wide network)
  lists each enabled rule path with its own count and threshold, grouped by
  what happens when the threshold is reached (notice, automatic temp ban,
  automatic permanent ban). Before, only the block row listed its paths; the
  upper levels showed a single path.
- Range card: a range that is not banned shows the same rule count for its own
  level ("Rule count"), from the same source as the IP card row.
- IP card with owner lookups turned off: the announced range, provider and
  country come from the owner cache the runs already use, so the "Announced
  range" row and its count are shown. Before, that row was missing.
- A wide network is called a wide network everywhere: its ban button said
  "Ban announced range" and its range card was titled "Announced range".

## 1.16.11 — 2026-12-01

Found by producing every new case on a real CSF and reading the emails, the
Slack messages and the panel with that data:

- IP card: a watched range that contains the address is shown even when the
  block's announced range is not in the owner cache (lookups off or not asked
  yet). Before, the card did not mention that watch at all.
- Suspicious block notification: the owner is on one line, as in the block ban
  sections, instead of being repeated on every IP line.
- Needs review: the note about when a line leaves the list no longer says
  "range" on a block line.

## 1.16.10 — 2026-12-01

- Measure impact and the IP tables: an address inside a watched range
  (announced range, network or wide network) now shows "… watched" with the
  kind of that range, as the IP card already did. Before, only a watched /24
  was shown.

## 1.16.9 — 2026-12-01

- Block rules can be set to **report only**: each block path has "When
  reached" (ban automatically, the default, or report). A reported block is
  not banned; it appears as *Suspicious block* under Needs review, in History,
  in the email and in Slack, with the same repeat rules as suspicious ranges
  (again only on a new IP, at most once a day; muting works). With this every
  rule cell has the same fields on every level.
- IP card: the block line says "to be reported" for paths set to report.

## 1.16.8 — 2026-12-01

- Block rules have the same choices as the higher levels. Each block path has
  its own **kind of ban**: the permanent-singles path can temp-ban (the block
  is then watched and, on repeating, made permanent like on the other paths),
  and the temp paths can ban permanently at once. A fourth path, **single bans
  of any kind** (permanent and temp singles counted together), is available
  and off by default. Defaults behave as before.
- One wording for every automatic ban, whatever the level: the log line, the
  notification line and the `csf.deny` / temp ban comment name the unit
  (block, range, network, wide network) and say what was counted
  ("3 permanent single bans", "3 temp single bans (at the same time)",
  "3 different IPs temp-banned within 72 hours", …). Emails and Slack carry
  three sections for all levels together: banned permanently, temp-banned,
  made permanent.
- "Which temp ban while watched makes it permanent" counts the unit's
  automatic temp bans during its watch on every level, whichever path placed
  them. For the spread-out path of the block this used to count only
  spread-out bans.
- History shows the path that counted for block bans too. *Watched*, the range
  card and the stop / restart watch windows describe the watch rule of a block
  from the rule that banned it, as they already did for ranges.
- IP card: the block line lists only the paths that are on.

## 1.16.7 — 2026-12-01

- The block (/24) rules now run through the same evaluator as the announced
  range, network and wide network levels: one count per path, one decision
  per block, one ban routine with the same safeguards. With the default
  settings the decisions are the same as before.
- A block is handled once per run: when several paths cross their threshold
  in the same run, the heaviest outcome is applied (permanent ban before
  temp ban).
- A block that is made permanent without the do-not-delete mark is now
  included in the end-of-run check of CSF's list limit, like every other
  unmarked automatic ban.

## 1.16.6 — 2026-12-01

- The rules card under Settings → Ban rules is titled "Automatic ban rules"
  (it was still called "Block ban (/24)" although it holds the table of
  every level).

## 1.16.5 — 2026-12-01

- **Watching at the upper levels.** An announced range, network or wide
  network that the plugin temp-banned automatically is now watched, like a
  block: it is listed under *Watched* with its remaining time, and the watch
  can be restarted or stopped from its menu. Every path of every level has
  its own watch period (`RULE_<level>_<path>_WATCH`), a repeat setting
  (`_REP`: which automatic temp ban while watched makes the unit permanent;
  `0` = never, the default) and a *do not delete* mark for units banned
  permanently through that path (`_DND`; off by default). With the defaults
  nothing the plugin decides changes; the only visible difference is that
  automatically temp-banned ranges appear under *Watched*.
- In the rules table these three fields are greyed out unless they apply
  (watch and repeat with an automatic temp ban, the mark when a permanent
  ban is possible), and the sentence above the table says how long the unit
  is watched and what a repeat does.
- **Every kind of unit is named and shown as what it is.** Announced range,
  network (/16) and wide network no longer borrow the block's texts: the
  History badge and its tooltip, the tooltip of the ban kind in *Active
  bans* and on the range card, the menu label ("Ban wide network"), the
  log, the emails and Slack messages name the unit. A range made permanent
  while watched is listed as *Made permanent* (it used to show as a plain
  permanent ban and was counted twice in the activity chart). Automatic
  range bans get three notification sections like block bans do (temp,
  permanent, made permanent), and a temp ban says for how long the range is
  watched. When an automatic ban could not be placed (the range contains
  one of the server's own IPs, would cut an allowed address, or csf failed),
  the notice and the History entry say why.
- **IP card.** The announced-range and network rows show the path that is
  counted and what reaching the threshold does (a notice, an automatic temp
  or permanent ban) instead of always saying "notice" with the *any kind*
  threshold; a level with no path on shows no count. A row says when its
  range is watched and offers *Restart watching* / *Stop watching*. A
  *Wide network* row appears while that level is on. The plain-text lookup
  lists watched ranges too.
- The list-limit check and the removal of old bans now cover automatic
  range bans and blocks made permanent, not only plain block bans: an
  unmarked automatic range ban that CSF deletes when its list is full is
  noticed, reported and watched; old-ban removal (when on) removes old
  unmarked automatic range bans as well.
- Chart series, the "since your last visit" bar and the weekly summary
  count block and range bans together under that name. The Terms list has
  entries for *Wide network* and *Suspicious wide network*, and its entries
  on watching, made permanent, do not delete and the network level describe
  the settings instead of stating one fixed behaviour.
- The weekly summary lists watched ranges that are about to expire along
  with the blocks.

## 1.16.4 — 2026-12-01

- **Temp-ban paths at the upper levels.** Announced range, network and wide
  network now have the two temp-ban paths the block has, with the same
  fields as their other paths and off by default: *temp bans at the same
  time* (`RULE_<level>_SAME_*`: the single bans temp-banned right now) and
  *spread-out temp bans* (`RULE_<level>_SLOW_*`: different IPs temp-banned
  within the counted period, even if never at the same time). Each level
  counts spread-out bans with its own period. After an automatic temp ban
  through the spread-out path has ended, the unit is banned again only once
  as many new IPs as the threshold have been temp-banned since — the old
  bans still inside the period do not bring the ban back on their own.
- Notifications list the reason of an IP that is no longer in the temp list
  (counted by a spread-out path) instead of leaving it empty.

## 1.16.3 — 2026-12-01

Third step of the general rule model. With the default settings nothing the
plugin decides changes.

- **Ban rules is one component.** A level selector (Block · Announced range ·
  Network · Wide network) and, for each level, the same table: paths as
  columns, the same rows with the same kind of input everywhere; on a phone
  one card per path, and fields that are not used with the current choice (a
  path that is off, the kind of ban while "Report" is chosen) are hidden.
  Which fields a cell has comes from the engine's schema, and names and help
  texts are built from the level, the path and the field instead of being
  written per setting. The save dialog and the settings history use the same
  names ("Announced range · Single bans of any kind · Threshold").
- **Paths at the upper levels.** Announced range and network can also count
  permanent single bans only (`RULE_PFX_PERM_*`, `RULE_N16_PERM_*`; off by
  default), next to the existing "any kind" path. When several paths of one
  unit reach their threshold, the heaviest result applies (permanent ban,
  then temp ban, then report).
- **Wide network** (`RULE_WID_*`, size `RULE_WID_BITS` = /8 … /15, default
  /12; off by default): a fixed-size address space wider than a /16, counted
  regardless of owner — for one region of a provider, or several providers
  sharing a region. It can report or ban like the other levels.
- A unit that reached its threshold at a lower level, by any path, is not
  counted again at the levels above.
- The summary above the table lists only the paths that are on.

## 1.16.2 — 2026-12-01

- Texts no longer state values that became settings in 1.16.1. The threshold
  help texts, the Terms entries for suspicious range / network, the History
  badge tooltips, the IP card ("in at least N separate blocks") and the
  suspicious-range email said "/17–/23", "at least 2 blocks" and "never
  banned automatically" as fixed facts; they now take the number from the
  settings or describe the choice.

## 1.16.1 — 2026-12-01

Second step of the general rule model: the two levels above the block
(announced range and network, /16) get their own rule settings. With the
default settings nothing changes: both still only report.

- **Each level can be turned off** (`RULE_PFX_ALL_ON`, `RULE_N16_ALL_ON`).
  Before, the suspicious range / network reports could not be turned off.
- **How many sub-units** the single bans must come from is a setting
  (`…_SUB`, default 2; was fixed in the code).
- **Report or ban automatically** (`…_ACT`). With `ban`, a range or network
  that reaches its threshold is banned by the plugin itself: temp (default,
  for `…_DUR`) or permanent (`…_BAN`). The same safeguards as a manual range
  ban apply: a range that contains one of the server's own IPs, or whose ban
  would cut an allowed address, is never banned and is reported instead; a
  muted range is left alone; the single bans inside stay. After a temp ban
  ends, the range is banned again only once a new single ban has arrived, so
  permanent single bans that are still there do not re-ban it on every expiry.
  The automatic bans show up under Active range bans and in History ("Range
  ban" / "Temp range ban"), and the dry run says what would be banned.
- **Widest announced range** handled as a range is a setting
  (`RULE_PFX_WIDEST`, /17 … /23, default /17 as before): with automatic bans
  on, it caps how many addresses one rule can close.
- Settings → Ban rules: one card per level with these fields; turning on
  automatic bans shows how many addresses a ban can cover and when a range is
  not banned.
- Settings history and the save dialog show the rule values in words for every
  level and path (the spread-out path's duration and mark were shown raw).
- The one-time 1.16.0 setting-name conversion has been removed (it is done on
  the installed server); `config.env.pre-1.16` there is its backup.

## 1.16.0 — 2026-12-01

First step of the general rule model: the ban-rule settings get one naming
scheme and every path gets its own settings. The decisions the plugin makes
with the default settings are the same as in 1.15.187.

- **New setting names.** `RULE_<LEVEL>_<PATH>_<FIELD>`: level `B24` (block,
  /24), `PFX` (announced range), `N16` (network, /16); path `PERM` (permanent
  single bans), `SAME` (temp bans at the same time), `SLOW` (spread-out temp
  bans), `ALL` (single bans of any kind); field `ON`, `N`, `WIN`, `DUR`,
  `WATCH`, `REP`, `DND`, `DNDN`. The old names (`THRESHOLD_*`, `TEMP_*`,
  `PERM_WINDOW_DAYS`, `SAYAC_RETENTION_DAYS`) are gone. An existing
  `config.env` and the setting-change records in the event log are converted
  once during the update (`tools/migrate-1.16.sh`, backups kept as
  `<file>.pre-1.16`); see `config.env.example` for the full list.
- **Every path has its own settings.** Spread-out temp bans no longer share
  the temp ban duration, the *do not delete* mark and the watch period with
  temp bans at the same time: each has its own (`RULE_B24_SLOW_DUR`,
  `RULE_B24_SLOW_DND`, `RULE_B24_SLOW_WATCH`), starting from the same values.
- **Every path can be turned off** (`RULE_B24_<PATH>_ON`), keeping its
  settings. Before, only spread-out temp bans could be turned off, and only
  through the "off" entry of its period list.
- **One watch per block, as before.** Its period is that of the path that
  temp-banned the block last; `WATCH_DAYS` is the period for watches outside
  the rules (a block whose permanent ban was removed outside the plugin, a
  watch restarted by hand). The list of watched blocks, the IP and range
  cards, the weekly summary, the promotion count and the clean-up at the end
  of a run all use this one decision.
- The email about temp block bans no longer states one duration in its
  heading; each block's line carries its own.
- Settings → Ban rules: the table has a state row (On / Off per path) and no
  "shared with …" cells.

## 1.15.187 — 2026-11-30

- Ban rules on a phone: the block-ban comparison table becomes one block per
  path (permanent single bans, temp bans at the same time, spread-out temp
  bans). Each block starts with its own one-sentence summary and lists only
  that path's settings, with the setting name above each box. Before, the
  narrow layout went setting by setting with all three paths under each, so
  one path had to be pieced together from seven groups. The desktop table is
  unchanged.
- Other phone fixes of the same kind (values whose column header is hidden on
  a phone): the watched list says "2 days left" instead of a bare "2 days",
  and long owner names wrap instead of being cut. In History, "Now" sits on
  its own line under the badge in every row; before it jumped next to the
  badge when it fit. The range card header no longer leaves a lone "·" at the
  end of the line when the owner wraps below.
- The spread-out threshold (`TEMP_SLOW_N`) is now a plain number box like the
  other two thresholds (2-50, default 3). Before, it was a list whose default
  "same as the temp threshold" silently followed the same-time threshold. A
  saved "same" is read as the same-time threshold's value, so nothing changes
  on such a server; where it was never saved and the same-time threshold is
  not 3, set it in Ban rules.
- The "Inside" box of the ban window shows the owner with the usual clickable
  AS badge instead of raw text.
- Sortable column headers (watched list, active range bans) now use the same
  small caps as every other table header; a general button rule had made
  them larger and regular weight.

## 1.15.186 — 2026-11-30

- The port-list window (Providers) and the rule window of a rented-server list
  now warn when the choice closes TCP 25: mail from mail servers at those
  providers or addresses to the hosted domains is refused too. Before, only
  the "add to the shared list" suggestion said so. The port-list window also
  says how many providers the shared list applies to.
- Pausing or resuming from Settings now shows the same effects as the Resume
  button in the header, and both say "CSF reloads (csf -r)" only when it
  really does: when the provider ban is on with providers in it. Before, the
  save window always warned about a reload and did not say what pausing does.
- The save window now also warns about the CSF reload when the allowed
  services are turned on for the first time (the `Include` line is added to
  `csf.allow`, which CSF only reads on a reload), and on any change to them
  when `LF_IPSET` is off. Later changes are applied to the allow set live.

## 1.15.185 — 2026-11-30

- "Slowly spread violations" is now called **spread-out temp bans** everywhere
  (panel, glossary, History, mail, Slack, `csf.deny` comments). "Slow" only
  meant "not at the same time" next to the same-time column, but beside the
  permanent singles column (counted over weeks) it read the wrong way round.
  Setting names (`TEMP_SLOW_*`) are unchanged.
- The counted period of permanent single bans (`PERM_WINDOW_DAYS`) now
  defaults to 30 days instead of 90. Each of those IPs is already banned on
  its own; the block ban only closes the rest of the block in advance, and the
  longer the period, the likelier it is that unrelated customers of a home or
  mobile network add up to a permanent block ban. Active attacks are caught by
  the temp ways. Servers whose `config.env` sets the value keep it.

## 1.15.184 — 2026-11-30

- *Settings → Ban rules*: a setting shared by both temp ways (temp ban
  duration, the *kept* mark, the watch period) no longer stretches across two
  columns, where its note looked as if it belonged to the third. The third
  column now says it is shared, and each cell's note sits under its control
  inside the column.

## 1.15.183 — 2026-11-30

- *Settings → Ban rules*: three choices that were fixed in the code are now
  settings in the comparison table, with today's behaviour as default:
  - the slowly spread violations threshold (`TEMP_SLOW_N`): how many different
    IPs the slow way needs; by default the same as the temp threshold, a
    larger number makes only the slow way stricter;
  - which temp block ban while watched makes a block permanent on the
    same-time way (`TEMP_PROMOTE_N`, default the 2nd; `0` = never);
  - whether a block made permanent through the temp ways gets the
    `do not delete` mark (`TEMP_PERM_DND`, default yes).
- The sentences that explained the watch rule (Watched blocks, the restart /
  stop watching windows, the range card, the weekly summary) said "permanent
  and kept if it happens again"; they now come from one place and say the
  current rule.

## 1.15.182 — 2026-11-29

- *Providers → port list*: the "Add …" button under "port-list providers hit
  services that are not in this list" adds the service to CSF's shared port
  list, which applies to every provider on the port list. The button now says
  so ("Add Mail sending (SMTP) to the shared list (7 providers)") and is no
  longer the highlighted choice. Each provider the violations came from gets a
  targeted "Ban only this provider fully" in its line (it switches to
  Everything, the others are not touched). When mail sending is suggested, a
  warning says that closing it also refuses mail from mail servers at those
  providers to the hosted domains (port 25).
- A pass over every button for the same kind of gap:
  - A provider's details suggested changing the shared port list even when
    the provider was on Everything (all ports already closed, and the shared
    list does not apply to it). Now it says all its ports are closed; on the
    port list it offers the targeted choice and says how many providers the
    shared list covers.
  - "Add to provider ban" said the whole network would be banned; it adds
    the provider with the shared port list. The window now says so and how to
    close the whole network, and, when provider ban is off, that saving
    applies the other providers in the list again too.
  - "Add to allowed services" (Measure impact) now always asks first and says
    the IP gets through on every port before every ban, and that allowed
    services get turned on if they are off. Before, it only asked when the
    IP was banned.
  - Removing all bans covered by a provider ban now says how many times CSF
    is reloaded (once per permanent or partial ban).
  - Excluding a whole range from the allowed services no longer says "this
    address": it gives the range size and says every address in it loses the
    allow.

## 1.15.181 — 2026-11-29

- *Settings → Ban rules* is laid out for comparing. The block ban card is
  now one table: the three ways a block gets banned (permanent single bans,
  temp bans at the same time, slowly spread violations) are columns, and every
  row asks the same question (threshold, counted period, result, temp ban
  duration, if it repeats while watched, do not delete mark, watch period).
  Every setting keeps its own key; nothing is merged. On a phone the table
  becomes rows with the column name above each value.
- Above the table, the rules as they stand are written out in plain
  sentences, built from the settings. A changed value is highlighted there
  before saving.
- Settings that depend on another one show it: while slowly spread
  violations are off, the "make permanent" choice that only applies to them is
  greyed out, and its hint says why.
- One kind of input per kind of value, on every settings page: counts and
  sizes (IPs, archives, MB, AbuseIPDB limits) keep the − / + box, and every
  duration (ban rules, list refresh and warnings, owner lookups, CSF's ASN data,
  history / run / ban history / log retention, DNS timeout, Imunify360 refresh,
  AbuseIPDB) is a list of plain choices ("3 days", "90 days", "off") instead of
  a number box. A saved value that is not in the list stays in it, so no setting
  is lost. Setting names no longer carry "(days)", "(hours)" or "(s)", since the
  value says it. Durations under a minute now read in seconds, as in the log.

## 1.15.180 — 2026-11-29

- A block that keeps coming back with slowly spread violations is now made
  permanent. Each slow temp block ban counts while the block is watched; the
  5th one (`TEMP_SLOW_PERM`, *Settings → Ban rules*, `0` = never) bans it
  permanently and marks it do not delete, like the same-time rule does the 2nd
  time. Before, slow violations only ever got temp block bans, so a patient
  attacker could come back after every one. In a month of real data, one block
  came back every 2–6 days and would have reached its 5th ban 15 days after the
  first. Removing a ban by hand does not reset the count; *Stop watching* does,
  and so does a block that stays quiet for the whole watch period.
- The IP card's block row shows where the block is in that count (for example
  "slow bans 2/5"); the email, the log, the `csf.deny` comment and History say
  which time it was.

## 1.15.179 — 2026-11-29

- The temp block ban's duration is now a setting, *Settings → Ban rules →
  Temp block ban duration* (`TEMP_BLOCK_H`). Before, it was always 12 hours,
  whatever CSF used. The default is **Same as CSF**: the time lfd temp-bans a
  single IP for (`LF_TRIGGER_PERM` while `LF_TRIGGER` is on). When CSF has no
  single temp ban time (`LF_TRIGGER` is off, so each service has its own, or
  `LF_TRIGGER_PERM` is permanent), it stays 12 hours. It can also be set to 1–168
  hours. The field shows the time in use and where it comes from; the email,
  the log, the `csf.tempban` comment and History give the actual time. The
  watch period does not depend on it.
- *Providers → port list*: the hint "port-list providers hit services that are
  not in this list" now says which provider and which IPs each violation came
  from (IPs open the IP card); before it only gave a count. The port list window
  lists the same.

## 1.15.178 — 2026-11-29

- The plugin now works alongside lfd's own block ban (`LF_NETBLOCK`). A block
  lfd banned this way shows in *Active bans* as *lfd network ban* (always
  permanent, not a plugin ban); before, it was listed nowhere and the block's
  card called it a line from outside the plugin. A new one is written to
  History with the last lfd bans in that block.
- *Settings → Ban rules* recommends turning `LF_NETBLOCK` off while it is on:
  with both on, lfd's permanent ban overrides the plugin's temp-first decision,
  and lfd's counter stays when the plugin lifts a block. It is the same On / Off
  switch as the other settings, confirmed with the Save bar; saving changes that
  one line in `csf.conf`, restarts lfd and is written to the settings history.
  The plugin only turns it back on if it turned it off itself, and install or
  update never touch it.
- The removal window of a block says how many bans lfd still counts for it
  while `LF_NETBLOCK` is on. Removing an lfd network ban does not offer to
  restore its IPs as permanent singles: lfd only ever temp-banned them.

## 1.15.177 — 2026-11-29

- Slowly spread violations are caught. A `/24` also gets a 12-hour temp ban when as many
  different IPs as the temp threshold (default 3) are temp-banned in it within
  `TEMP_SLOW_H` hours (default 72), even if never at the same time. The
  existing rule only counts temp bans at the same time, so violations coming
  from one IP a day in the same block went unnoticed: in a month of real data,
  one block reached 19 offending IPs before it was banned. Only bans after the
  block's last ban or manual removal count, so the same old bans don't ban it
  again when the 12 hours are up, and this rule alone never makes a block
  permanent (that still needs the temp threshold at the same time while the
  block is watched). `TEMP_SLOW_H=0` turns it off; it is in *Settings → Ban
  rules*.
- The email and the History entry say when a temp block ban came from this
  rule, and the IP card's block row shows the count for it.
- The README's trigger table still said permanent block bans remove the
  singles; since 1.15.175 they stay.

## 1.15.176 — 2026-11-29

- A block with an allowed address inside is now banned when that allow keeps
  working under the ban: the allowed address still gets through, the rest of
  the block is closed. Before, any allow list entry overlapping the block
  stopped the ban. Measured with real traffic through CSF: a full `csf.allow`
  entry, a temp allow (`csf -ta`) and a port rule paired with its
  reverse-direction rule get through a banned range; `GLOBAL_ALLOW` and
  `DYNDNS` chains come before the ban chain too.
- The block is still skipped, as before, when the allow would be cut by the
  ban: `csf.ignore`, `csf.rignore` and `CC_IGNORE` (these only stop lfd), a
  one-way port rule, the Imunify360 allow list, one of this server's own
  addresses, or an allow covering the whole range.
- The email, the History entry, the ban window and the range card name the
  allowed entries that keep getting through.
- The Glossary's allow list entry said a single-port allow line "opens just
  that port"; under a ban it does so only together with its reverse-direction
  line, and a one-way line lets nothing through.

## 1.15.175 — 2026-11-29

- Block bans no longer remove the single bans they cover. Before, an
  automatic permanent block ban deleted the single bans inside it from
  `csf.deny`, a manual range ban offered **Remove covered entries** (on by
  default), and temporary single bans already covered by a permanent block
  were lifted; a restore mechanism then put things back when the block was
  removed. Now everything inside stays as it is, and once a block ban is
  lifted each single ban keeps working on its own. The gain from removing them
  was small (a few dozen lines over two months on a busy server, against a
  1,000-line limit), while removing and restoring entries made the behaviour
  harder to follow.
- Removing a range ban lists the single-IP bans inside it and offers **Also
  lift the N single bans inside** (off by default; `do not delete` lines are
  never lifted). Left unchecked, the permanent ones count towards the block
  threshold as usual: if they meet it, the block is banned again on the next
  run, and the window says so. From the command line: `--action unban CIDR
  --singles`.
- Bans added before this version did remove what they covered; removing one of
  them still offers **Restore** as before.
- In the manual ban window, an *Everything except* ban inside the range is now
  pointed out: the services it leaves open stay open under the new ban too,
  because CSF applies allows before bans.

## 1.15.174 — 2026-11-29

- On servers where CSF has IPv6 turned on (`IPV6 = "1"`), a single IPv6
  address in lfd's temporary ban list broke the plugin. The overview did
  not load at all, and runs silently counted no temporary singles, so a
  /24 that had reached the temporary threshold was not banned. The plugin
  works on IPv4 only; IPv6 lines in the temporary list are now skipped
  (they still count towards the list's size limit).
- A range can carry two bans at once: a temporary ban from the plugin and
  a permanent `csf.deny` line from somewhere else (for example lfd's own
  `LF_NETBLOCK`). In that case:
  - **Remove ban** in the panel removed the permanent line and left the
    temporary ban, the opposite of what the window said. It now removes
    the ban the window shows. From the command line, `--action unban`
    removes neither and asks for `--layer perm` or `--layer temp`.
  - The range card listed only the plugin's temporary ban ("59 min left")
    and hid the permanent line; it now lists both.
  - **Now** showed "temporary · 52 min left"; it now shows the permanent
    ban, which stays after the temporary one ends.

## 1.15.173 — 2026-11-29

- The date at the end of a csf.deny line (`- Sat Sep 26 12:00:00 2026`)
  is now read by a single rule everywhere. Before, six places each had
  their own copy of that rule. On a hand-edited line with trailing spaces,
  a Windows line ending, or no weekday, some of them found the date and
  others did not: the ban history in the IP card, for example, showed such
  a ban as undated while the ban list showed its date. Lines written by
  CSF and lfd themselves were never affected.

## 1.15.172 — 2026-11-29

- Every setting is now defined once, in the engine's settings table: its
  name, its allowed values or range, its default, and whether **Try before
  saving** can use it. The settings list, the checks, the defaults, the
  provider settings group, and what the panel and its server side accept
  are all built from that table. Before, the same information was written
  out by hand in six places, and a mismatch between them could reject a
  valid value or skip a setting during a trial run. Nothing changes in
  the values you see or save.

## 1.15.171 — 2026-11-28

- The provider card uses the same sections as the IP and range cards:
  **Now**, **History** (violations and offending IPs) and **Measure
  impact** in its own section (it sat at the bottom of the offending IPs
  table). A provider whose violations are all on a rented list now shows
  the list's name (it was empty).
- The provider ranking shows **Now** on every row: banned, partly banned
  (port list) or not banned. The note about violations on the services
  the port list leaves open is a separate line; it used to share one
  badge with the state.
- **Muted** rows show **Now** too.
- A partly banned or allowed **Now** badge keeps its state colour (it was
  grey, unlike the same state elsewhere).
- The range card (`/24` or narrower) has an AbuseIPDB button that opens
  the range's page on the AbuseIPDB site, like the IP card.

## 1.15.170 — 2026-11-28

- The IP card and the range card use the same sections in the same
  order: **Now** (the verdict and what can be done), **Open findings**
  (Needs review, mute), **Covering bans and rules** (allow entry, lfd
  ignore lists, the upper levels table), **History** (ban history, tried
  accounts; on the range card **Inside the range**), **Measure impact**,
  **Who**. Empty sections are left out. The IP card used to mix the
  verdict, allow entry, mute, Needs review, ban history and the impact
  measurement under "This IP"; the range card had no sections.
- The range card asks AbuseIPDB by itself when it opens (`/24` or
  narrower), like the IP card; the "Check on AbuseIPDB" button is gone.
  It is one block check per range, cached for 24 hours; when the day's
  block checks are used up the card says so.
- AbuseIPDB texts no longer address the reader ("your server", "open a
  block and check it").

## 1.15.169 — 2026-11-28

- The **Now** field reads naturally when a list, provider or country ban
  covers the item: "inside blocklist SPAMDROP" (it said "inside the
  blocklist SPAMDROP ban"). A covering range still reads "inside the
  1.2.3.0/16 ban".

## 1.15.168 — 2026-11-28

- Active bans and Watched follow the same row layout as History and Needs
  review: a **Now** column. In Active bans it shows the ban's state badge,
  the rule under it as plain text ("closed: Web") and the wider ban that
  covers it ("inside the /16 ban", provider, country or rented-server
  list), which used to sit in the Owner column. In Watched it shows a
  temporary block ban with its time left, the ban that covers the block,
  or *not banned*; that used to be squeezed under the address.

## 1.15.167 — 2026-11-28

- History and Needs review show an item's state today in one place, the
  **Now** field: *banned*, *partially banned*, *allowed*, *inside the …
  ban* or *not banned* (plus *watched* or *muted*). In History it sits on
  the newest row of each item, right after the event name (it was a note
  at the end of the text). Needs review gets a **Now** column, and its
  *State* column is now called **Finding**: what the row reports and how
  the item is protected today are no longer in one column.

## 1.15.166 — 2026-11-28

- History: the "banned now" badge (solid red) had grey text that could
  not be read; it is white again, like every solid badge, and so is the
  address link inside it.
- List search boxes keep the cursor when the page refreshes itself every
  minute (since 1.15.164 the refresh dropped it while typing).

## 1.15.165 — 2026-11-28

- History has a search box. It searches the whole event log on the server,
  not only the entries the page has loaded: an address, a range, an AS
  number or an owner's name, upper or lower case. An IP also finds the
  range bans that contain it, and a range finds the events of the
  addresses inside it. Results page like the list itself, and the filter
  chips still apply. (1.15.164 left History without search.)
- `csf-autogroup --events MODE T N Q` takes the same search as its fourth
  value.
- Email, Slack and the plain-text lookup use the panel's words in a few
  more places: "Allow entry" for the allow-list record (it was also
  "allowed by", "allow list:" and "entry:"), the weekly summary's card
  names ("Most blocked providers", "Banned providers"), "in force since"
  for violations under a ban, "made permanent" in the log, and one
  wording for a hostname that resolves back to the IP.

## 1.15.164 — 2026-11-28

- Every long list pages the same way: **‹ ›** under the list with
  "1–10 of 43". Needs review, Muted, the provider rankings, Banned
  providers and the lists inside cards used *Show more / Show all /
  Collapse* instead.
- Watched can be sorted by any column like Active bans; when a list is
  longer than one page it gets the same search box (address, AS number,
  name or country). The provider ranking on the Providers tab is 10 per
  page and searchable.
- History has no search box: the panel holds only the newest part of the
  event log, so a search there would miss older entries. An IP's card
  shows that IP's own ban history.

## 1.15.163 — 2026-11-28

- Counts say what they count: a number of bans reads "N single bans", a
  number of addresses "N IPs" (the panel, email, the weekly summary and
  the log said "N singles" in some places). Comments the plugin writes
  to csf.deny keep their old wording, so existing lines still match.

## 1.15.162 — 2026-11-28

- One name per thing, in the panel, the glossary, email and Slack:
  - The rented-server section and its lists are "Rented-server lists"
    everywhere (it was also "Rented servers"; in Turkish three names).
  - A watched block that is banned for good is "Made permanent" in
    History, the glossary, email and the summary, and the button is
    "Make permanent" (it was also "Came back, permanent").
  - A ban or allow added from the panel for a chosen time is a
    "temporary" ban / allow, as in CSF (it was also "timed").
  - Turkish: on / off switches for layers and settings say "Etkin /
    Devre dışı", so "kapalı" only ever means a port a rule closes
    ("kapalı: Web").
- The weekly summary's provider-ban table shows the same rule text as the
  panel ("closed: Web", "everything closed") instead of raw port numbers.
- Glossary fixes found by checking it with the same term rules as the
  rest of the panel.

## 1.15.161 — 2026-11-28

- Email, Slack and the plain-text lookup now use the panel's words for the
  same things:
  - The lookup shows country and provider bans as "country ban FR ·
    everything closed" and "provider ban AS16276 · closed: Web" instead
    of raw "CC_DENY" / "CC_DENY_PORTS" lines with port numbers.
  - The lookup says "Announced range" (not "announced block"), "Owner"
    and "Last run", and shows remaining time as "12 h left" (not
    "720 min" or "12h").
  - "Violations under a ban" lines name the covering ban the same way as
    email ("provider ban AS1 · everything closed, open: Web").
  - The list-limit email no longer claims CSF deleted the bans; like its
    body and the panel, it says they were removed outside the plugin.
  - The weekly summary counts "suspicious ranges / networks" (both were
    counted, only one was named), "lfd is not running" matches the panel,
    and the open-service line says the violations came after the ban.
  - The panel names the allowed-service list when it cannot be
    downloaded.
- Plain-text lookup labels with Turkish letters line up with the others.

## 1.15.160 — 2026-11-28

- Internal: which event types put a ban in place, carry the ban's IPs,
  raise a review finding or count as "new" is defined once in the engine;
  the panel reads it from the status output instead of keeping its own
  lists.

## 1.15.159 — 2026-11-28

- A ban's name is the same in a table cell and in its badge. The IP's own
  ban reads as a state ("permanently banned", "temporarily banned · 5 h
  left", "partially banned · closed: Web"); a ban that covers it reads by
  name, as in email ("range ban 1.2.3.0/24", "temporary range ban
  1.2.3.0/24 · 5 h left", "partial ban 1.2.0.0/16 · closed: SSH"). Before,
  a cell said "range ban (1.2.3.0/24)" where the badge said "range
  banned", and a cell left out the remaining time.

## 1.15.158 — 2026-11-28

- Provider, country and rented-server-list states follow the same rule
  wording: "<what covers it> · <what it closes>", for example
  "provider ban AS16509 · closed: Web" or "rented-server list AWS ·
  closed: port 443, UDP 443". Before, the same state read "provider ban ·
  everything", "country ban (FR) · port list only", "rented-server list
  (AWS)" or "AWS list", depending on the screen.
- Port lists inside a state no longer break it apart (a state covering
  ports 80 and 443 was split at the comma).

## 1.15.157 — 2026-11-28

- What a ban or list closes is written the same way everywhere — every
  panel screen, the Terms page, email, Slack and the plain-text lookup:
  "closed: Web", "everything closed" or "everything closed, open: SSH",
  next to the state it belongs to ("partial · closed: Web",
  "provider ban · everything closed"). Before, the same rule appeared in
  about twenty different forms ("partial · Web", "only Web blocked",
  "provider ban: port list (Web)", "partial range ban · TCP 22").
  Remaining time reads "5 h left" in the list badge too, and port lines
  use service names instead of raw port numbers.
- "Run in progress" lights up as soon as the run starts. The run marker was
  written only after the run had loaded its settings and taken its lock,
  several seconds after the cron tick. If a previous run is still going,
  the new one leaves that run's marker alone.
- The Overview period selector reads "Period [7 days | 30 days]", sits on
  the left, and shows the selected period clearly.

## 1.15.156 — 2026-11-28

- "Run in progress" (blue dot) now comes from a small marker the run writes
  while it holds its lock, read by a light request the panel sends once a
  second after the cron tick. The full status reply takes longer than a
  typical run, so it could only ever report a run that had already ended.
  The marker is read without touching the run lock, so the check can never
  make a cron run skip.

## 1.15.155 — 2026-11-28

- The check at the cron tick now actually runs. The countdown jumps from
  the last second straight to the next run's full interval and never reads
  zero, so the extra status request at the tick was never sent and a short
  run was only seen by chance.

## 1.15.154 — 2026-11-27

- The run card shows a run in progress again (blue pulsing dot). The panel
  worked out the server's clock from when the status reply arrived rather
  than when it was asked for; with a slow status reply it thought the server
  was about ten seconds behind, asked too late at the cron tick and missed
  a short run every time. The check at the cron tick also no longer waits
  for a status request that was already on its way.

## 1.15.153 — 2026-11-27

- A panel tab left open while the plugin was updated (from another tab, the
  panel or the command line) now says so above the header and offers a
  reload. Before, the header showed the new version number while the page
  kept running the old screen files.

## 1.15.152 — 2026-11-27

- Provider data read from CSF's own files no longer shifts when a field is
  empty: an IP missing from CSF's ASN data showed its country code as the
  provider ("ASUS" on the IP card), and an IP without a country showed the
  provider name as its country.
- A range whose blocks belong to more than one provider no longer shows a
  single provider in its card header; the Owner row lists all of them.
- Allow list and rental list boxes: the description line no longer runs
  under the "Addresses" and remove buttons in the top corner.

## 1.15.151 — 2026-11-27

- A range whose only entry is a single IP banned by hand from the panel no
  longer says "all violations above are cut" (1.15.150 looked for the wrong
  class: the plugin counts its own manual single ban as "other"; now a
  service whose IPs are all manual bans is not a violation).

## 1.15.150 — 2026-11-27

- Names and reasons are no longer cut short with "…". Provider and owner
  names, hostnames, "most frequent" reason lines, rule captions and the
  second line of list rows wrap onto the next line when they don't fit;
  before they were cut even where there was room beside them.
- The ban reason kept in notifications and on the panel is no longer cut at
  100 characters, and the reason shown for crawl / port findings is no
  longer cut at 80.
- Active bans: the description now says the list holds the plugin's range
  bans and the range and single-IP bans set by hand from the panel (it
  still said "range bans").
- Owner names drop the network handle that CSF's ASN data puts in front of
  the name: "M247 M247 Europe SRL" is now "M247 Europe SRL",
  "TELLCOM-AS Superonline …" is "Superonline …". Panel, mail and Slack use
  the same rule. The provider name read from CSF's ASN data is no longer
  cut at 80 characters.
- IP and range cards show the country with its name ("MY Malaysia") in the
  card header and in the Country row; only the code was shown. The owner is
  shown once (header) instead of again under "Who".
- A watched block that is banned permanently on its own (for example by
  hand, keeping the single bans inside) no longer says "x IPs within the
  watch period and it gets banned" and no longer offers "Make permanent" or
  "Restart watching": the card says the watch record is kept and goes on
  only if the ban is removed.
- A watched block with no ban offers "Ban the block permanently (/24)"
  instead of "Make permanent" (there was nothing to make permanent).
- A range whose only entry is a single IP banned by hand no longer says
  "all violations above are cut"; a manual ban is not a violation.
- Provider card: the header shows the country with its name like the IP and
  range cards; the "Violations" line no longer repeats a service breakdown
  that counted differently from the one above the IP table (per ban with the
  earlier service vs. per IP as "banned again"); the hint about the shared
  port list appears only when the provider is banned.
- IP card of a temp-banned IP shows the time left next to "Temporary"
  under its own ban; it was only inside the collapsed CSF line.
- AbuseIPDB: with no reports in the query window the card says "no reports
  in the last 90 days" instead of "0 reports (0 users)" next to an older
  last-report date. The IP card, the ban window and the terminal lookup use
  the same text.

## 1.15.149 — 2026-11-27

- The health dot and the CSF / lfd / cron chips in the Overview status bar
  are green again while protection runs. 1.15.146 had made them grey, which
  read as "stopped". The green dot now pulses slowly while protection is
  healthy (a run in progress keeps its faster blue pulse); a paused or
  unhealthy plugin keeps its problem colour and a still dot.
  The "On" badge of the protection layers on the Providers tab is green as
  well (grey "On" was hard to tell from "Off").
- Colour rule corrected: green means allowed *or fine* (protection running,
  nothing to review, safe to ban), at the good end of the importance scale.
  The ▲ / ▼ changes in the summary boxes and "stays open" in the ban
  summary are plain now; a falling ban count is not "good" and a rising one
  is not "attention".
- Blocked badges are filled red with white text (permanent, temporary,
  made permanent); before they were pale pink with a light border and hard
  to tell from the red outline of a partial ban.
- Owner names are shortened by one rule everywhere. A name given as
  "AS28126 - BRISANET …" showed as "- BRISANET …"; History printed the
  owner text stored with the event ("3xK Tech GmbH, DE") while the lists
  showed today's owner — History now uses the same owner as the lists. The
  IP card and range card headers show the owner the same way (flag, AS,
  name) instead of "AS28126 · BR".
- A "violation under a ban" of a provider, country or rented-server list
  (no range, one IP) shows that IP, its state and its menu in History; the
  row had no address.
- An allowed-service box says which of its sub-lists were removed (e.g.
  "Removed: GPTBot"); its catalogue description still named them.
- Every collapsible section shows ▸ / ▾ ("Closed lists", "Excluded from
  allowed services", "CSF line", "How it works"); the browser's own marker
  was hidden, so they looked like plain headings.
- The plugin's own csf.deny comment shows as "manual single ban (root)"
  instead of the raw "csf_autogroup: … - do not delete", and its service
  as "manual ban" instead of "other".
- IP and range cards: the "Allow list" line shows allow entries only. lfd's
  ignore sources (csf.ignore, csf.rignore, CC_IGNORE…) get their own
  "Ignore (lfd)" line, and a reverse-DNS / country check that could not be
  done is a note, not a list entry (a banned range read "Allow list:
  csf.rignore" when only the DNS lookup had failed). An allow in csf.allow
  with a port range no longer cuts the result sentence ("csf.allow (tcp in
  d=1"), and an incoming-only allow no longer claims to beat every ban.
- Range card: the section is "Bans on this range" (it also lists partial
  bans); counts read "7 of them closed by …" and name the closer when it is
  a blocklist, country, provider or rented list; a range banned by a line
  outside the plugin shows that ban. Level rows of the IP card show a
  level's own ban first (and "also inside …"), and say when a partly banned
  block is watched.
- "Active range bans" is now "Active bans" (list, summary box, mail): it
  also holds the single-IP bans set from the panel (full or partial), and
  the box counted them as ranges. A "Single IP" filter shows those. lfd's
  single bans are still kept apart.
- AbuseIPDB: the report count says its window ("0 reports, last 90 days"),
  since the last report date can be older than the window.
- The restore note of a single ("restored when 172.94.9.0/24 was removed")
  is no longer cut off by the reason's length limit.
- Smaller: no empty strip above the first section of the IP card; the
  registry is written in capitals (LACNIC); a list ring at "0%" draws no
  dot; "Nothing to look at" wraps cleanly on phones; provider bars and list
  rings are neutral grey instead of the interface's indigo.
- The current-state record of every listed address is built faster: allow
  list and csf.deny entries are looked up by range instead of being scanned
  in full for each address. The output is the same; on a large allow list
  the status took about 0.4 s less, and the IP card, range card and Measure
  impact use the same function.

## 1.15.148 — 2026-11-27

- The panel takes every service's ports from the engine (the status carries
  the TCP ports of each service and the UDP ports a partial ban writes for
  it). Before, the panel kept its own copy of the table, kept equal by hand;
  once it had missed six cPanel ports and four mail ports. The engine's partial
  ban takes its UDP ports from the same definition.

## 1.15.147 — 2026-11-27

- *Watched*: the days left show amber when the watch is about to end, never
  red (the end of a watch is not a block). A permanent list 90% full shows
  dark orange (serious), like the other list warnings.
- On a phone the last date under the activity chart was cut off at the card
  edge; it is now aligned to the right.
- On the Providers tab the unit next to a layer's number (*IP / range*) could
  run past its cell on wide screens.

## 1.15.146 — 2026-11-27

- The "now" note on a History row is the address's state chip, coloured by
  its current state (blocked, partly blocked, allowed, or plain); the event
  badge itself has no colour since 1.15.145.
- Things that are simply fine are plain: the "protection running" dot, the
  "nothing to review" bar and the *On* marker of each layer on the Providers
  tab. The count of offending IPs on a rented-server list box is plain too
  (it is a measurement).

## 1.15.145 — 2026-11-27

- Colours follow one rule everywhere (panel, emails, Slack). Colour marks two
  things only. The state of an address: red filled = blocked (permanent, timed
  or made permanent alike), red outline = partly blocked, green = allowed,
  plain = not banned. The importance of a finding or problem: amber =
  attention, dark orange filled = serious (violation under a ban, firewall
  problem, a list filling up, AbuseIPDB 50+). Before, colour meant four
  different things: teal for timed bans, violet for made permanent, blue for
  partial bans, pink for both "allowed" and "ban not working", and red also
  for health problems.
- History badges: actions and routine events (bans, making permanent, allows,
  provider bans, settings) carry no colour, only icon and text; detections
  carry their importance. The address's state now stays in the row's note.
- *Needs review* badges (ban not working, violation from an allowed IP, open
  service) are findings and show as *attention*.
- Health markers that are fine are plain; only a problem is coloured.
- *Terms* has a new *Colours* section.

## 1.15.144 — 2026-11-27

- A range ban inside a country ban (or a provider's "everything" ban) is now
  also listed under *Providers → Bans no longer needed* and removed by its
  "remove all" button. Before, the *Active range bans* row already said
  "inside a country ban" but the card and the button did not know about
  country bans. One function now decides this for the row, the card, the
  button and the remove window.

## 1.15.143 — 2026-11-27

- The IP card's *Wider levels* rows (block, announced range, network) read the
  same state record as the rest of the card. Before, a row only looked at the
  plugin's own range bans and the CSF range lines: a block closed by a country
  ban showed "not banned" while the card's country row said the country was
  banned, and rented-server lists, CSF block lists and Imunify360 were not
  considered at all. A level inside a wider partial ban now says which
  services are closed.
- The History menu no longer offers **Ban IP** for an address that is allowed
  now, the same as its IP card (an allow comes before any ban; the allow has to
  be removed first).
- The remove window of an automatic block ban lists the singles that removing
  will actually restore, from the same function the removal uses. Before, it
  listed every address of the ban, including ones that are banned now, inside
  another range ban or allowed, which the removal skips; the count and the
  "banned again on the next run" warning could be wrong. Skipped addresses are
  now counted in a note.
- Every *Needs review* row carries its drop-off date from the engine; the panel
  no longer works it out on its own.
- Whether a block is still watched is decided by one rule everywhere. The
  *Watched* list counted whole days from seconds and could differ by a day
  from the IP card around a daylight-saving change.

## 1.15.142 — 2026-11-26

- The lists, their menus and the History notes now decide "is this item
  already closed by another ban" from the same state record as the cards. The
  status output carries a record for every listed item and for the block and
  network above it (`sts`). Before, two separate fields covered only part of
  it: wide range bans (`wide`) and the country or provider code (`gcov`).
  Rented-server lists, CSF block lists, Imunify360 and timed range bans were
  missing. Both fields and the panel's own `outerCover` check are gone.
- The state record joins adjacent country / provider ranges before checking.
  A /16 covered by two adjacent /17 zone lines counts as covered, as the old
  check counted it.
- Looking up the covering country, provider or list ranges uses a binary
  search over sorted ranges instead of scanning every range for every item.
- A History row's menu offers no ban until that item's state record has
  arrived (it is redrawn when it does), instead of guessing. When the block is
  closed only by the plugin's own temporary ban, the History menu offers
  "Make permanent", as the IP card does.

## 1.15.141 — 2026-11-26

- The History "now" notes from 1.15.140 did not appear: the new `states` call
  rejected every request because its input check (one pattern repeating a
  group up to 299 times) does not compile in PHP's regular expression engine.
  The addresses are now checked one by one. A new test compiles every pattern
  in `api.php` and `lib.php`, so this kind of fault is caught before release.

## 1.15.140 — 2026-11-26

- The "now" note on History rows reads the same state record as the IP card.
  Before, the panel worked it out on its own. It said "no longer banned" for an
  address LFD had banned temporarily while the IP card said "banned", and it
  missed bans it did not know about (Imunify360, block lists, timed range
  bans). Until the record arrives the note stays empty rather than guessing.
  The panel asks for the records of the newest rows through a new read-only
  call (`states`) and refreshes them every minute.
- Whether another ban already covers an item, which the History and list menus
  use, also comes from that record when it is available.

## 1.15.139 — 2026-11-26

- Four **Measure impact** texts in Turkish still spoke to the reader in the
  second person ("your sites", "your allows"). They now name the thing itself
  ("the sites on the server", "the allows in csf.allow"). The text check that
  should have caught them missed the dative ending; it now covers it.

## 1.15.138 — 2026-11-26

- **Measure impact** timed out on a real server with 1.15.137. Right after
  cPanel's daily statistics run every site log starts inside the window, so
  every site's archive was read, and the check started several processes per
  archive and per candidate part. With 825 sites it took longer than the
  180-second limit. Archive reading now runs in one Perl process, with one
  `gzip -dc` per archive. On a test machine with 825 archives it went from 244
  seconds to 4, with the same result.
- Reading archives has a time limit. Sites not reached in time are not read,
  and the result lists them as not measured for the full 24 hours, with the
  reason. A measurement always returns a result.

## 1.15.137 — 2026-11-26

- **Measure impact** could show much less than "the last 24 hours". cPanel's
  statistics run empties each site log about once a day and moves its lines to
  the user's monthly archive, so a measurement taken soon after that run saw
  only a few minutes or hours. The missing hours are now read from the archive,
  but only the parts written inside the window, never the whole month.
- The archive is checked before it is used:
  - it belongs to the owner of the log;
  - its part headers match its own first part;
  - it decompresses without error;
  - every line is a log line.

  An archive that fails any check is not used.
- The result now states the coverage it actually measured: how many sites were
  completed from the archive, and how many could not be measured for the full
  24 hours, with the shortest coverage and the reason.
- Sites whose name points to another server that is not a CDN were counted as
  "behind a CDN, a ban cannot cut these". Requests that reach this server for
  such a site come directly, and a ban cuts them, so they are now counted as
  open. Only sites whose response headers show a CDN stay in the CDN group. The
  same rule applies to the reason given for a violation under a ban.
- Log times are read with each line's own time-zone offset. Before, they were
  compared with the server's local time, so a web server logging in another
  zone shifted the window.

## 1.15.136 — 2026-11-26

An address's current state is computed in one place. Before, the engine
computed it in six places and the panel in twelve, and the same address could
be shown differently from screen to screen:

- An address that was both allowed and banned was "allowed" on the IP card but
  "permanently banned" in **Measure impact**. It is now allowed everywhere, with
  the ban shown as not working.
- Imunify360's block list was only seen by **Measure impact**. Imunify360 is
  now read from its installed rules and shown on every screen. Its grey list
  (only the verification page reachable) counts as a partial block.
- A rented-server list set to *everything* was "partly banned" on the IP and
  range cards. It is now blocked.
- A timed range ban was not counted as covering the addresses in it. The IP
  card offered narrower bans, and the range card for a /24 inside it did not
  say it was closed.
- A temporary ban line with ports was shown as a full ban. It is now partial.

The rented-list and provider details and the range card's IP table read the
same record. The engine has a new `--obj-state ADDRESS…` command that prints
the record.

## 1.15.135 — 2026-11-26

- A DNS answer of `SERVFAIL` or `REFUSED` was read as "no record". `dig +short`
  prints nothing and exits 0 in that case. So when the server's resolver could
  not answer Team Cymru, every owner refresh replaced the known announced range
  with an empty one, and the IP card showed no range. DNS answers are now read
  with their status code. Only `NOERROR` and `NXDOMAIN` count as answers;
  anything else is a failed lookup that keeps the cached data. The IP card
  shows the cached range or owner as an earlier lookup and says why it could
  not be asked. Team Cymru failures are counted on their own, so they no longer
  switch off reverse DNS for the rest of the run.
- The ban guard copies UDP port bans too: partial bans with UDP ports (such as
  UDP 443 for HTTP/3) and `CC_DENY_PORTS_UDP`. Before, only TCP was copied.
- The block ban window asks for the owner whenever it is not cached. Before, it
  asked only when `CC_DENY` or `CC_DENY_PORTS` was set. An unused Team Cymru
  query for /16 ranges was removed.

## 1.15.134 — 2026-11-26

First part of a code-wide clean-up: the same question is now answered in one
place. This release fixes the cases where two copies gave different answers.

- Removing a block ban with "restore the singles" could write the wrong IPs
  back to `csf.deny`: after a "violation under a ban" record on the same range,
  it took that record's IPs (the violators) instead of the ban's own. The
  removal record and the panel (the unban dialog's list, the IPs shown for a
  ban) had the same mix-up. Only the events that put a ban in place are read
  now, from one shared list.
- `CC_IGNORE` and `CC_ALLOW` are checked against CSF's own data instead of
  Team Cymru's answer for the first IP: `CC_IGNORE` the way LFD does it (CSF's
  `iplookup`, per banned IP, only while `CC_LOOKUPS` is on, as in LFD), and
  `CC_ALLOW` against CSF's zone files. The "Needs review" source text uses the
  same check. Neither needs DNS any more.
- A rented-server list that really got smaller (less than half of the previous
  one) was never accepted; the "same smaller list three times in a row" rule
  existed only for allowed services. Both now share one download library
  (`tools/fetch-lib.sh`), which also replaces the copies of the download,
  page-link and IPv4 functions.
- Partial bans keep TCP and UDP ports apart (`ports` and the new `uports` in the
  status output). Whether a provider ban already covers a partial ban compares
  TCP with TCP and UDP with UDP; before, a UDP port was looked up in the TCP
  list. UDP 443 counts only when the server serves HTTP/3, the same rule as
  "is this service closed" (the range card's own copy of that rule ignored
  HTTP/3 and never asked for DNS's UDP 53).
- Owner info has one source per question: provider (ASN, name) from CSF's
  `ip2asn` data and country from CSF's IP location data — the data CSF's own
  country and provider bans use — and the announced range from Team Cymru
  (CSF has none). Before, all of it came from Team Cymru, which can differ:
  on a real server's 1,104 blocks the ASN differed in 22 and the country in
  637, so a provider or country shown on screen was not always the one CSF
  would block. Cached entries switch over on the next run without new DNS
  queries; the IP card and the lists use the same lookup, and the card names
  the source of each field.
- The "Needs review" note wrote SSH port 22 instead of the server's SSH port.
- Settings: the server-side gate (`api.php`) no longer rejects long values the
  plugin accepts (many own lists, all default addresses); the plugin now
  rejects an unknown source name or the same source twice in `SVC_URLS` /
  `CLOUD_URLS`; the installer accepts the same alert addresses as the plugin.

## 1.15.133 — 2026-11-26

- A list that can't be downloaded now says why, on its box under Providers
  (for a box with several sources, which one), in the warning bar and in the
  notification: the HTTP status the server returned, a timeout, a DNS, connect
  or TLS error, a cut-off transfer or broken JSON, no list link found on the
  page, a download with no usable IPv4 range (or none picked by the filter), or
  a list that shrank to less than half. Before, the box only said "not
  downloading". The warning bar also uses the list's name instead of its
  internal key.
- The address editor of a box, and the details of a rented-server list or a CSF
  blocklist, open right under the box or row that was clicked instead of below
  all of them (on a phone that meant scrolling to the end of the page).
- No more scrolling by hand after a list changes under the finger: paging
  through Active range bans, Watched blocks or the provider list, and "Show
  less" on a long list, bring the card's top back into view when it had
  scrolled off (History already did this); closing a provider's details with
  the button at their bottom brings the provider row back into view.

## 1.15.132 — 2026-11-26

- Allowed services: a built-in **Anthropic (Claude)** box
  (`https://claude.com/crawling/bots.json`). Anthropic publishes a single list
  for ClaudeBot (AI training), Claude-SearchBot and Claude-User, so the box
  allows all three together. The README now says that a chip on the Google or
  OpenAI box can be removed to leave that kind of visitor out (for example
  OpenAI without GPTBot).
- A source can also be removed from the box's address editor: every row has
  the same "remove" action as the × on its chip.
- Addresses and provider numbers inside status badges and notes open their
  card too: the "inside the … ban" badge in History and on the IP card, the
  provider-ban line and the mixed-owner note on the range card, the covered
  bans list. The provider badge in the covered bans list opens the provider
  card like everywhere else (it went to bgp.he.net).
- In the offending-IP table of a provider or list, a repeat ban read from
  csf.deny no longer shows lfd's raw line; it reads "repeat ban" like the
  other tables.
- List sizes say what they count. The allowed-services, rented-server and
  blocklist counts (boxes, list rows, the combined file, mails and the log)
  are list entries, each a single IP or a range, not single addresses: they
  now read "IPs / ranges".
- The note that Yandex and Facebook publish no address lists is gone from
  the allowed-services card.

## 1.15.131 — 2026-11-25

A pass over every screen, fixing each kind of inconsistency everywhere at once:

- **Plain wording.** Panel texts, the glossary and the mails no longer address
  the reader or use possessives ("your entries", "if you ban it"): they name
  the thing instead ("entries added by hand", "with a ban on the port list").
- **Addresses are links everywhere.** An IP or range in a sentence (a card's
  verdict, an allow entry, a History detail, a mute note, the impact summary)
  opens its card. The card's own address is not a link.
- **Counters lead somewhere.** The number in the *Active range bans* and
  *Needs review* summary cards jumps to that list. Each total next to the
  activity chart opens History filtered to that kind and period, counted the
  same way as the chart; the filter chip clears it.
- **One way to change a state.** The state itself ("Blocked: Web") is the
  link that opens its settings, for rented-server lists and the shared port
  list; the separate "What to block" / "Change" links are gone. The detail
  button is the same on provider rows, rented-server boxes and CSF blocklists.
- **No repeats.** The "empty in CSF" warning is a short state on each provider
  row, with the explanation in its tooltip. An IP table whose rows share one
  owner shows the owner once above the table. Web targets list each site once
  with its paths. A row whose current state matches its record no longer says
  it twice. Service counts read "name number" everywhere.
- **Layout.** Boxes in one row have the same height. The IP card's levels go
  from the narrowest range to the widest, then country, provider and lists. A
  watched block says it is watched instead of "not banned". State badges in
  lists stay on one line.
- **Keeping the place.** When the panel redraws (after an action, a refresh or
  a measurement), the item that was clicked stays where it was on the screen,
  even if something above it grew or shrank. On phones the page used to jump.

## 1.15.130 — 2026-11-25

- One period selector (7 or 30 days) above the summary cards and the activity
  chart sets both. The change shown in each summary card is against that
  period; the selector used to be inside the chart only, and the cards were
  fixed to 7 days. The review card says how many days the list holds.
- Every AS badge opens a provider card (the same side panel as the IP card):
  whether the provider is banned in CSF, its violations, its offending IPs and
  **Measure impact**, with a ban button when it is not banned.
- Service summaries always read name then number ("repeat bans (no service
  record) 5", not "5 repeat bans …").

## 1.15.129 — 2026-11-25

- After an action from the IP or range card (ban, remove, allow, change), the
  card shows the new state as soon as the action is done. It used to wait until
  the whole page status was reloaded, so the card still said "not banned" for
  several seconds after the "banned" message. The rest of the page is refreshed
  in the background, and the card is redrawn once more when that is done.
- The "working" box (banning, waiting for CSF) is shown above an open card.
  It used to be drawn behind the card, so nothing seemed to happen.
- The next button in a card reopened after an action no longer says "try again
  in a few seconds": the card's own data was fetched after the action.
- **Measure impact** in the IP card and the range card: the last 24 hours of
  web requests from that address or range, with the same buckets as for a
  provider. If the address has its own full ban, it shows whether requests
  still reached your sites after the ban.
- Measure impact of a rented-server list or a CSF blocklist no longer shows a
  "provider ban" badge on each listed address.

## 1.15.128 — 2026-11-25

- Faster status (panel refresh): the listening mail ports (Exim, Dovecot) are
  read with one `ss -ltnp` call instead of two and kept for 10 minutes. On a
  busy server this call walks every process and can take more than half a
  second.
- Sorting inside the engine uses byte order. With a UTF-8 character setting
  GNU sort was many times slower on the same data (the output is the same).

## 1.15.127 — 2026-11-25

- Returning to the panel tab opens one status request instead of two: when
  the browser reported the tab visible twice in a row, each opened its own
  request, and on a busy server both took the full status time.
- A single network error no longer shows "Can't reach the server": the panel
  retries after 2 seconds (or when the tab becomes visible again) and shows the
  warning only if the retry fails too. Phone browsers cut the connection of a
  tab in the background, which showed the warning for a few seconds after
  coming back.
- After an action (ban, allow, removal), only the source details that are open
  are reloaded. Before, every list whose violating addresses the page had
  loaded was requested again, which delayed reopening the IP card.
- Status output: the partial-ban rows build their input once instead of once
  per partial ban; more detailed profiling marks (`AG_PROF=1`) for the
  suspicious-network count and the provider-ban coverage.

## 1.15.126 — 2026-11-24

- Measure impact checks whether an active list works: for a CSF blocklist
  that is on, and for a rented-server list that is on and closes ports 80 and
  443, it reports requests that still reached your sites from the list's
  addresses after the plugin first saw the list on ("the list did not cut
  them", with examples) or that none came ("the list works"). Before, an active
  list was measured as if it were off. The measured rented-server list's own
  addresses are no longer counted as "already closed" in that case.

## 1.15.125 — 2026-11-24

- Measure impact: "Responses allowed services got" now lists the counts by
  response code and by service when opened. Before, its title gave the totals
  but the open section showed only the explanation unless a request had been
  refused.
- Measure impact counts requests from 127.0.0.0/8 and the server's own IPs as
  "the server itself" instead of open addresses a ban would cut: CSF never
  filters them (loopback traffic, including connections to the server's own
  IP, does not enter CSF's chains). A blocklist with private ranges (such as
  BOGON) now says it cuts connections from those addresses arriving over the
  network card, not the server's own traffic.

## 1.15.124 — 2026-11-24

- Measure impact treats CSF blocklists as lists: it no longer asks what
  changes "if you ban with Everything" or shows a provider's verdict for them.
  When no requests came, lists (rented-server lists too) say "from this
  list's addresses" instead of "from this provider".
- IPv6 blocklists (such as SPAMDROPV6) are no longer taken for empty sources:
  the check counts their IPv6 lines and the row says so; their details say the
  list has no IPv4 addresses instead of "not downloaded yet".

## 1.15.123 — 2026-11-24

- CSF blocklists are turned on and off with the same On / Off switch as the
  other layers on the Providers tab and saved with the Save bar, instead of a
  ⋯ menu and a window of their own. The confirmation lists the changed lists
  and what saving does (`#` in `csf.blocklists`, `csf -ra`); a list turned on
  by hand has its switch locked with the reason.
- Each blocklist's source is checked once a day at the refresh hour: how many
  addresses it gives, whether it opens (HTTP code) and whether it contains
  private or reserved ranges. The row says when a source is empty (for example
  a list merged into another), does not open, or would also cut local networks.
- Blocklists have the same "Details" window as providers and rented-server
  lists: the offending IPs in the list and, on request, Measure impact.
- Settings test: the panel's number limits and the engine's validation, and
  the engine's defaults and the panel's, are compared.

## 1.15.122 — 2026-11-24

- AbuseIPDB settings (Settings → Server → AbuseIPDB): lookups can be turned
  off without removing the key (`ABUSE_ON`); how long an answer is kept
  (`ABUSE_CACHE_H`, 24 hours by default); daily IP and block lookup limits
  (`ABUSE_IP_MAX` 1000, `ABUSE_BLK_MAX` 100), after which no new lookup is
  sent and the cards say the limit is reached; and how many days of reports
  count (`ABUSE_MAX_AGE`, 90; block lookups at most 30). Before, the cache
  and the report period were fixed and the limits were only counted.
- A saved AbuseIPDB key is shown masked in its own box, with "Change" and
  "Remove key", instead of a badge next to an empty box.

## 1.15.121 — 2026-11-24

- After saving a setting that is applied to the firewall right away (allowed
  services, the combined services file, provider ban, rented-server lists,
  exclusions, resume), the settings are read again once applying has finished.
  Before, they were read while it was still running, so cards such as the
  combined services file kept showing the old "last written" time until the
  page was reloaded.
- Excluding an address from the allowed services no longer leaves the panel
  stuck in "working" when the apply request fails.

## 1.15.120 — 2026-11-24

- The combined services file writes single addresses without `/32`: Apache's
  ModSecurity refused the whole list at the first `/32` line
  (`@ipMatchFromFile`).
- Before a new combined file replaces the old one, it is checked with Apache's
  configuration test (when Apache is installed); a list Apache rejects is not
  written, the previous file stays, and the reason is logged and shown in the
  settings. A rule that reads the file can no longer break the next Apache
  restart.
- New notification kind "Combined services file problems" (`IE_SVCX`,
  `IC_SVCX`, on by default) in Settings → Notifications: Apache rejecting the
  new list or a failed web server reload goes by email and Slack once per
  problem and into History; Slack also gets a message when it is fixed. The
  settings card shows the reload's error line too.
- The combined services file options moved to Settings → Sources and refresh →
  Allowed-service lists, next to the lists' other refresh options.

## 1.15.119 — 2026-11-24

- Allowed services can also be written to a single file,
  `/opt/csf-autogroup/services-all.txt` (Providers → Allowed services →
  Combined file, off by default): the same addresses CSF allows, one per line,
  for a ModSecurity `@ipMatchFromFile` rule or PHP. Written only when it
  changes, never shrunk to less than half at once; optionally the web server is
  reloaded gracefully after a change, because ModSecurity reads the file only
  at start.

## 1.15.118 — 2026-11-24

- The *CSF blocklists* card moved from Settings to the *Providers* tab, where
  it sits with the other protection layers (rented servers, provider bans,
  allowed services) and has its own summary tile at the top. Lists that are
  on are shown directly, lists that are off are folded under "Lists that are
  off". The tab's introduction and the allowed-services summary now speak of
  all layers.

## 1.15.117 — 2026-11-24

- Settings → Sources and refresh: a *CSF blocklists* card lists every entry of
  `csf.blocklists` (on or off, addresses loaded, last download, lfd's last
  line when an enabled list has no file yet). A list can be turned on or off
  from its menu; the window says which line changes and that csf and lfd
  restart. The plugin only turns off lists it turned on itself, and the
  change is recorded in the settings history.
- The settings history shows the AbuseIPDB key change by name instead of the
  raw `ABUSEIPDB_KEY`; a text check makes sure every recorded setting has a
  name in the panel.
- IP card: for a range you banned by hand, the block line no longer calls the
  bans that were inside the block "the reason of the ban"; it says the ban was
  added manually and lists the bans that were in the block at that time.

## 1.15.116 — 2026-11-24

- AbuseIPDB in the range card: a `/24` or narrower range can be checked with
  the "Check on AbuseIPDB" button (block check: reported addresses of the last
  30 days with score, reports and last report). The card does not ask by
  itself (100 block checks a day on a free account); answers are cached for a
  day and the range's ban window shows the cached summary. Settings shows the
  day's IP and block check counts.
- The glossary no longer has a second, outdated AbuseIPDB entry saying the
  plugin does not query AbuseIPDB.
- IP card: the AbuseIPDB part shows the score as a coloured badge (grey 0,
  orange 1–49, red 50+) with the reports next to it and the last report and
  usage type below; the extra "Open in AbuseIPDB" link is gone (the card's
  footer already links there). The "last report" text showed a stray `{1}`
  because two panel texts had the same name; the panel check now fails on
  duplicated text names.
- IP card levels: the counts say what they are counting towards ("to be
  banned: permanent singles 1/3", "for a suspicious-network notice: 1/5 bans
  from this provider, in at least 2 separate ranges (now 1)").
- Turkish texts that ended without a verb (for example "… daha önce.") were
  rewritten; a text check keeps them out.

## 1.15.115 — 2026-11-24

- The AbuseIPDB key field no longer makes the browser's password manager
  treat the settings page as a login form (it could fill the saved user name
  into WHM's search box). The AbuseIPDB card now uses the same layout as the
  other settings cards.

## 1.15.114 — 2026-11-24

- AbuseIPDB in the IP card. With an API key (Settings → Server → AbuseIPDB;
  the free plan allows 1,000 checks a day) opening an IP card asks AbuseIPDB
  about that address and shows its confidence score, the number of reports
  and reporters, the last report and the usage type, with a link to the full
  page. The ban window shows the same line. The answer is kept for a day, so
  opening the card again does not use another check; private and local
  addresses are never sent, and runs and list screens never ask. The score is
  only shown, it does not take part in any ban decision.
- The key is kept in its own file readable only by root, not in `config.env`.
  The panel passes it to the engine on standard input, never on the command
  line; the settings history, the log and the panel show only its last four
  characters. Leaving the field empty removes it.
- The blocklist examples named a list that CSF's own `csf.blocklists` does
  not ship; they now name Blocklist.de, which it does.

## 1.15.113 — 2026-11-24

- CSF's own blocklists (`csf.blocklists`: Spamhaus DROP, DShield, Tor,
  Blocklist.de…) are now known to the plugin. An address in an enabled list
  shows as *blocklist NAME* (everything blocked) in the IP card, its result
  line and *Measure impact*; a later lfd ban on it is a *Violation under a
  ban*, in the panel, email and Slack alike. Before, the IP card said "not
  banned" for such an address. A disabled list's file left on disk is not
  counted. The glossary has the term.
- The same in the other places that ask "is this address already closed":
  the range card (a range wholly inside a blocklist is shown as fully
  closed), the range and IP ban windows (a note says the list changes daily;
  the ban is still offered, your own ban stays), the source details table,
  an allowed IP's "ban has no effect" result, and the provider suggestion
  count. Blocklists are not used to suggest removing your own bans.
- Tests: `AG_KOK=name,…` runs only the given roots of the state table (a few
  seconds instead of minutes).
- Roadmap: blocking in Cloudflare for sites behind it.

## 1.15.112 — 2026-11-23

- An allowed-service or rented-server list whose download was cut off is no
  longer taken as the new list. Before, a download that timed out or lost its
  connection was still read, and if it held more than half of the previous
  addresses it replaced the list. Now a failed transfer, or a JSON list that
  does not parse to the end, keeps the previous list, the log says why, and
  the usual retry and "could not download" warning follow.

## 1.15.111 — 2026-11-23

- Downloaded lists (allowed services, rented-server lists) are written to a
  temporary file and then moved into place. Before, the file was emptied and
  rewritten in place, so another reader at that moment (CSF's restart hook,
  or an outside tool that reads the lists) could find it empty or half written.

## 1.15.110 — 2026-11-19

- New read-only call for other tools on the server: `api.php?a=tempban_check&ip=…`
  (GET, WHM session) says whether an IP is in CSF's temporary list, until when
  and on which ports, reading `csf.tempban` directly. Meant for self-service
  unblock modules that otherwise ask `csf.cgi`. See "Temporary-ban check for
  other tools" in the README.

## 1.15.109 — 2026-11-18

- *Violation under a ban* now says why it happened when the cause is known,
  in the panel, the email and Slack alike: CSF was reloaded within lfd's
  counting window before the ban (with the time of the reload), or the site
  the IP hit is behind a CDN. Reloads done by hand (`csf -r`, `csf -ra`) are
  now seen too: CSF runs `csfpost.sh` on every reload and the plugin's lines
  there record the time. Before, only the plugin's own reloads at the very
  moment of the ban were noticed.
- Documentation (With Imunify360, `tools/ban-guard.sh`): Imunify360 redirects
  cPanel's ports 2082 and 2083 for every address, not only for addresses on
  its grey, splash-screen or captcha lists.

## 1.15.108 — 2026-11-16

- IP and range cards: when an action started from a card (allow, ban, change
  ban, remove) finishes after the card was closed, the card is no longer
  opened again. Allowing several IPs one after another brought the previous
  IP's card back on top of the next one.

## 1.15.107 — 2026-11-13

- IP rows of a repeat ban no longer say it twice ("repeat-banned · Repeat ban
  (PERMBLOCK): …"): the service says repeat-banned, the reason continues from
  there. In emails and in the panel tables.
- Suspicious range email: the introduction explains what an announced range
  is instead of "/17-/23" in brackets, which read as the size of the range
  listed below it.

## 1.15.106 — 2026-11-13

- An IP that lfd ignores (csf.ignore and the like, or the server's own
  address) is reported only when its failed attempts reach lfd's own ban
  threshold within `LF_INTERVAL` (`LF_TRIGGER`, or the service's `LF_*`
  setting). lfd does not count an ignored IP and logs every attempt, so a
  single mistyped password opened a Needs review row and sent a notice, while
  an allowed IP was reported only at the threshold.

## 1.15.105 — 2026-11-13

- `csf-autogroup lookup IP` shows a rented-server list under its own name with
  what its rule closes. It was printed as "CC_DENY <list name>", as if the
  address were in a country or provider ban.
- The same output says "Allow list" (it still said "Whitelist"), and messages
  name what a rented-server rule closes by service ("Web"), as the panel does.

## 1.15.104 — 2026-11-13

Found by producing a violation under a ban on a real CSF and opening the panel
on that data.

- A range that has a ban of its own and a Needs review row (violation under a
  ban, open service) now offers the same actions everywhere. Active range bans
  offered Change ban / Remove ban, while the Needs review menu and the range
  card of the same range offered only Mute.
- Range card: a fully banned range with a violation-under-a-ban record no
  longer says "every violation above is cut; nothing to do" right under it.
- Violation-under-a-ban email and log: what a partial ban closes is named as in
  the panel ("Web"), not as raw ports.
- Weekly summary, new block bans list: a manual ban no longer shows the IPs of
  another record of the same address as its reason, shows its owner, and a
  manual single-IP ban is not listed (as it is not counted).

## 1.15.103 — 2026-11-13

- IP card: a single IP's own partial ban says "from this IP" (it said "from
  this range").
- Range card: a range with no ban at all no longer adds "Open for the range as
  a whole: …" under a result that already says every service is reachable.

## 1.15.102 — 2026-11-12

- History: the badge of a manual ban says its kind in words too — "Manual
  ban", "Manual partial ban", "Manual temp ban". The colour already told them
  apart, but all three read "Manual ban".
- The weekly summary counts block bans, temp block bans, promotions, suspicious
  ranges and skips the way the Activity chart does (the same block on the same
  day once; a manual range ban is a block ban). It counted raw events, so the
  email and the chart could show different numbers for the same week.
- The Activity chart no longer counts a manual single-IP ban as a block ban.
- "Violation under a ban" has its own dark, filled badge and History icon. It
  shared the amber of a suspicious network, though it means something else: a
  service that should be closed was reached.

## 1.15.101 — 2026-11-12

- One term: the panel, emails and log say "allow list" everywhere ("whitelist"
  and "allow list" were both used for the same thing, once in one sentence).
  "Whitelist" is kept only where Imunify360's own list is meant.

## 1.15.100 — 2026-11-12

- A dry run now shows the Needs review notices too (violation from an allowed
  IP, open service, violation under a ban). It still writes nothing: no History
  record, no email, and the next real run reports them as usual.
- History: entries taken from the plugin log (older than the event log) show
  the owner as well, and their IP rows say "reason not recorded" instead of
  "Other". The IP table of a block ban shows each IP's owner.
- Range card: "last ban" is shown only for a time that comes from the ban
  history. For an allowed or ignored IP the time of lfd's last record was
  labelled as a ban.
- Rented-server rule: "Web closed" also requires UDP 443 when the server
  listens for HTTP/3, and "DNS closed" requires UDP 53, as the engine decides
  it. A rule closing only the TCP ports was shown as closing the service.
- A reason or owner name containing a quotation mark is no longer cut at the
  mark in the range card and the weekly summary.
- A block that is banned temporarily again after its watch period ran out is
  shown as watched right away, not only after the run finishes.
- Settings: an invalid entry in the "everything" provider list shows its error
  next to the list. A long list description (up to 120 letters in any
  alphabet) is accepted. The stored rented-server port list may be as long as
  the provider one.
- install.sh accepts only minute fields cron accepts (`*/1`–`*/59`, `0`–`59`).

## 1.15.99 — 2026-11-12

From a walk through the wide desktop layout and every Settings section.

- History shows the owner for an address that is no longer in any list too
  (it was shown only while the address was listed).
- Active range bans: the owner column is wider; most names were cut off.
- Settings texts: *Days kept in the list* names every row kind (suspicious
  ranges, violations under a ban); *Remove old block bans automatically* points
  to the period above it, not below; the suspicious network threshold says that
  the singles of a reported range are not counted again; the Slack batching
  interval says where it is set.
- The log size uses the language's decimal separator.
- Settings history shows a custom source as "name (address)" instead of the
  stored form.

Leftovers from the text-against-code review.

- Needs review no longer builds "Skipped" (/24) and "Suspicious network" (/16)
  rows out of allowed IPs. Those rows counted an allowed IP's attempts as bans,
  so a block the run never considered could show as "Skipped". Each allowed IP
  has its own row ("Allowed" / "Ban has no effect") with its last record; IPs
  under one allow range still share that range's row.
- A rented-server list that is not selected was downloaded without its filter
  (for AWS: every range, not only EC2), so "N offending IPs are on this list"
  was too high. Selected and unselected lists now use the same source line.
- An open-service row in Needs review is dated by the first violation after
  the ban; it used to show "now" and looked new on every visit.
- IP card: an allow line for every incoming port (`tcp|in|d=1:65535|s=IP`)
  against a ban that only cuts incoming traffic is shown as allowed, like the
  Needs review row already said, and names the direction.
- IP card: when singles of a block do not count toward the block threshold
  because their service is already blocked, the card says how many count.
- Measure impact: a rented-server list that blocks everything is coloured as a
  full ban, and the tooltip gives the list's rule.
- Top providers: the bar uses the ranking weight (a block ban placed by hand
  carries none).
- The status band is no longer green while CSF is in testing mode.
- `THRESHOLD_TEMP_16`, unused since 1.9.10, is gone from the settings.

## 1.15.98 — 2026-11-12

- A single-IP ban placed from the panel (permanent or timed) was missing from
  the active bans list: History said "no longer banned" and offered *Ban IP*
  again while the IP card said "fully banned". The plugin's own single-IP bans
  are now in the list (lfd's single bans are not; they are counted toward the
  thresholds as before).
- The row alignment for a provider without a known country now also holds in
  the provider ban list (1.15.97 fixed only the suggestion list).

## 1.15.97 — 2026-11-12

More from the item-by-item walk through the live panel.

- *Ban IP* is in the History menu of a single address too (it was only in the
  IP card). The address is looked up when you click, and the same check as the
  card decides: if it cannot be banned (allowed on every port, the server's own
  address, already banned) one window says why and offers the IP card.
- A covering ban is named the same way everywhere: "provider ban AS…",
  "country ban …", "rented-server list …". The IP card's result line used to
  show the raw CSF setting name instead.
- Settings → Notifications names violations under a ban in the review class.
- The range card says when the blocks of a range belong to more than one
  provider.
- A banned provider without a known country keeps the row alignment.

## 1.15.96 — 2026-11-12

Found by walking the live panel item by item after 1.15.95.

- An IP with its own partial ban had *Change ban* in its row menu but not in
  its IP card; the card has it now.
- The same action was called *Remove* in the menus and *Remove ban* in the IP
  card; it is *Remove ban* everywhere.
- The range card's header could name a different provider than its own *Owner*
  section and the list row (seen on a /20 whose blocks belong to two
  providers); the header now uses the same source.
- When the announced range is the /16 itself, the IP card listed the same
  address twice (*Network* and *Announced range*); the second row is gone and
  the network row says the announced range is the network.

## 1.15.95 — 2026-11-12

The same item now offers the same actions on every screen.

- The range card built its own buttons: a temp block ban offered only *Remove*
  there, while its row menu offered *Make permanent* and *Ban network*; a
  watched block had no *Restart watch*, a partial ban no *Change ban*. The card
  now shows exactly the row menu's actions.
- The IP card's level rows (block, announced range, network) show that item's
  own actions, the same ones as in its row menu: *Make permanent* and *Remove*
  for a temp block ban, *Change ban* for a partial ban, the watch actions for a
  watched block. From below, a level is offered with the action its own row
  uses (a temp block ban used to read *Ban block permanently* in the IP card
  and *Make permanent* in the list).
- After an action taken from a card succeeds, the card reopens with the new
  state.
- When the range an owner announces is the block (or the network) itself, the
  IP card says so instead of silently leaving the announced-range row out.
- An announced range that is not in any list can be banned from History too.
- Addresses in card tables no longer break across lines on a phone when the
  text beside them is long.

## 1.15.94 — 2026-11-12

One decision for "is this single ban already covered by a wider ban".

- The plugin now keeps a ledger of every covering ban (range ban, temp range
  ban, partial ban, provider or country ban, rented-server list) with the time
  it first saw it and the ports it closes. A ban that was already in place when
  the plugin is updated starts at the update; nothing is claimed about the past.
- Every single ban is judged on its own, in one place, and the block threshold,
  the suspicious range / network counts, Needs review and the notifications all
  read that decision:
  - banned before the covering ban, or within lfd's counting window after it
    started (`LF_INTERVAL`): not counted, nothing reported;
  - banned later for a service the covering ban leaves open: counted as usual;
  - banned later for a service the covering ban closes: not counted, recorded
    as a new *Violation under a ban* (History, Needs review, email and Slack in
    the review class; once per ban per day, new IPs only). The record says if
    `csf -r` was running when the IP was banned.
- Under a provider ban, a country ban or a rented-server list the decision used
  to be all or nothing: if one offending IP hit an open service, every IP was
  counted, and if all were covered the whole warning was dropped. Now only the
  IPs that hit an open service count.
- Singles banned before a partial ban no longer count toward the automatic
  `/24` ban either (they already did not count toward suspicious networks).
- A suspicious network (`/16`) no longer counts the singles of an announced
  range that is over its own threshold: that range is reported as a suspicious
  range, and the same IPs are not reported twice. The IP card's network count
  follows the same rule, and the "most singles are in range X" hint is gone.
- One row per address in Needs review: when an address has more than one
  state (suspicious network, repeating, violation under a ban, open service),
  all of them show as badges in the State column, and the IP card and the range
  card show the same badges and notes. An open-service finding on a range that
  already had a row used to be left out; the "repeating" badge sat in the notes.
- The weekly summary counts violation-under-a-ban records with the other
  review records.

## 1.15.93 — 2026-11-11

Texts that described a rule differently from what the code does were corrected.

- *Try before saving* ran with the saved permanent single window instead of the
  unsaved one: the panel sent it but the plugin's server side dropped it.
- Removing a temp block ban offered to restore its single bans and said the ban
  leaves the permanent list. A temp block ban is only lifted (`csf -tr`); the
  window now says so and has no restore option.
- Without `dig` / `host` (or with lookups off), the dependency note said blocks
  relying on `CC_IGNORE`, `CC_ALLOW` or `csf.rignore` are not banned; they are
  banned, since those lists can't be checked. The lookup setting says this too.
- Old block removal: the window said "do not delete" blocks are removed too;
  they are kept, and so are blocks tried recently.
- The weekly summary's provider counts showed the provider-ban heading instead
  of "+N blocks not from CSF Auto-Group" (one message name was used twice).
- Several texts still said a watched block becomes permanent "if it comes back"
  or "on the next violation"; they now give the real condition (the temp
  threshold reached at the same time, or the block threshold in permanent
  singles), and say that blocks whose ban was removed outside the plugin are
  watched too.
- Allowing an IP for a limited time no longer says its permanent ban is
  deleted: only an allow with no end does that.
- Texts no longer say CSF is reloaded where it is not: removing a temp ban,
  excluding an address from the allowed services (LF_IPSET on), saving settings
  that don't change the provider ban.
- Pausing: the texts list everything that is removed (provider and
  rented-server bans, the block counter, the ban guard) and that no
  notifications or weekly summary go out.
- Port list limits: the error said "at most 15" for provider and rented-server
  ports, which accept 50; the per-list rule has its own message (ranges with a
  dash, `/udp`, at most 15).
- Notification channels: firewall and list problems go by email once a day
  while they last and to Slack once when they start and once when resolved;
  run notices also cover old-block removal and lists that can't be downloaded.
- Smaller corrections: settings paths in emails, the English order of numbers
  in two log lines, rented-server texts that assumed "selected ports" for every
  list, the crawl criterion ("10 or more" IPs), the owner and Imunify360 refresh
  texts, Needs review drop dates (the latest date; a row drops earlier when it
  no longer applies), open services counting IPs, suspicious ranges counted with
  networks in the summary filters, the `LF_SELECT` / `IGNORE_ALLOW` notes.
- A cron line that runs every minute (`*`) or at listed minutes (`0,30`) was
  read as "runs are not scheduled" or as hourly; the run interval is now read
  from both forms.
- Unused panel texts were removed.

## 1.15.92 — 2026-11-11

- The texts about watched blocks say what actually makes them permanent: within
  the watch period, as many of the block's IPs as the temp threshold being
  temp-banned at the same time (temp bans that come and go one by one do not
  add up), or the block's permanent singles reaching the block threshold. The
  range card said "if 3 more temp bans come", which read as a running count;
  other texts said "if it comes back". Changed in the range card, Watched,
  the badge hints, History, Settings, Terms, the weekly digest and the README.

## 1.15.91 — 2026-11-11

- The announced range of an IP is the most specific prefix its owner
  announces. Team Cymru can answer with several nested prefixes (for example
  3.98.0.0/15 inside 3.64.0.0/10) in a different order each time; the plugin
  took the first line, so the IP card and the list menus could offer
  different ranges for the same IP. Owner entries saved before this version
  are refreshed over the next runs (50 blocks per run), and an IP lookup that
  sees a different range refreshes that block first.

## 1.15.90 — 2026-11-11

- List menus (Active range bans, Watched blocks, History) offer *Ban
  announced range* like the IP card. Both now decide the wider levels (block,
  announced range, network) in one place; before, the menus did not know the
  announced range at all. The status data carries each block's announced
  range for this.
- One look per kind of element: buttons and links had their font size taken
  from wherever they sat (a small button was 13.5 px in the IP card and 12.5
  px in lists, a link 12, 12.5 or 13.5 px). Table headers in cards match the
  list headers, the "Flagged" header no longer takes the time column's size,
  and both empty-state sizes are the same.

## 1.15.89 — 2026-11-11

- The ban window for an announced range wider than /16 names the range and
  how many whole networks it covers. In 1.15.88 it treated the range as a
  /24 ("…/12.0/24", 256 addresses). The range card offers the ban for these
  ranges too.

## 1.15.88 — 2026-11-11

- An announced range wider than /16 (down to /8) can be banned from the IP
  card, like the /17–/23 ranges. Before, only /17–/23 could be banned, while a
  whole provider could; CSF accepts such a line and loads it into its ipset as
  one entry.
- The allow-list check before a range ban looks at every block in the range.
  It only looked at the blocks of the range's first /16, which made no
  difference for /16 and narrower bans.

## 1.15.87 — 2026-11-11

- Times in the panel use the server's clock, like the mails, the plugin log,
  the csf.deny comments and cron. They used the browser's time zone, so with
  the browser in another zone a card could show a raw line at 13:29 next to
  the panel's 14:29, the "Next run" countdown could count to the wrong minute
  and the chart's day labels could shift by a day.
- Rows with two lines (Muted: address and owner) have the same top and bottom
  spacing as other rows on wide screens; they touched the row edges.
- The provider rows in Most blocked providers and Banned providers are the
  same component and start at the same place; the rank number is gone (the
  order already shows the ranking).
- The IP card says why an announced range wider than /16 has no ban button.

## 1.15.86 — 2026-11-11

- Settings → Ban rules no longer estimates "about N more blocks would be
  banned" when a block threshold is lowered. The estimate only counted single
  bans per block, while the run also leaves out blocks that overlap an allow
  entry, are already closed by a country or provider ban, or are muted, so it
  could promise bans that would not happen. The field now points to *Try
  before saving*, which runs the plugin's own dry run with the unsaved values
  (the network threshold has worked this way since 1.15.75).

## 1.15.85 — 2026-11-11

- Each IP line in a notification mail shows the service first, like the IP
  table in the panel: service · reason · tried accounts (for example
  "SSH · (sshd) Failed login"). For a repeat ban the earlier ban's service
  sits next to it ("banned repeatedly · earlier ban: SSH").
- Page counters and the counts in card headers use the thousands separator
  everywhere. Active range bans, Watched blocks and Muted showed raw numbers
  (1234 instead of 1,234).

## 1.15.84 — 2026-11-11

- History's ⋯ menu offers the same actions as the row in Overview. For a
  suspicious range it offered "Ban anyway", which banned only the range's
  first /24; it now offers "Ban the announced range", like the list. The
  announced-range suggestion of a suspicious network row was missing there too.
- Every list builds its row menu in the same order: IPs, decision actions
  (narrowest ban first, change, remove), Mute, IP card.
- "Exclude from allowed services" shows the same label and hint in every row.

## 1.15.83 — 2026-11-11

- A state has the same colour on every screen. "Measure impact" showed bans
  in the error red and allowed requests in green; the IP card's level table
  showed a temporary block ban and a country port ban in the permanent-ban
  colour; the provider ranking showed "Already blocked in CSF" in green. They
  now use the same colours as the lists: permanent, temporary, partial,
  allowed.
- A timed manual ban shows in the temporary colour in the lists and in
  History, like other temporary bans.
- The "inside /16", "in the country ban" and "in the provider ban" tags look
  the same in every list (Watched blocks used a different badge).
- A few addresses that looked like links but did not open anything now open
  their card.

## 1.15.82 — 2026-11-11

- Clicking an address opens what it says everywhere: an IP opens its IP card,
  a range opens its range card, also inside cards. Before, range links carried
  the range's first IP, so inside a card some of them opened that IP's card
  instead of the range.
- The IP card's owner line shows the flag first, like every list.

## 1.15.81 — 2026-11-11

- The owner of an address is shown the same way in every list and card: flag,
  AS badge (full name on hover) and the short organisation name. The IP list
  under a row now shows the badge too instead of plain text, and the IP card's
  owner and provider lines use the same badge instead of bold text.

## 1.15.80 — 2026-11-11

- A repeat ban (`PERMBLOCK`) in a warning's IP list now names the service of
  the earlier ban in the panel too (*repeat ban · earlier ban: Web*), as the
  email already did. Applies to warnings recorded from this version on.

## 1.15.79 — 2026-11-11

- Lists of offending IPs look and read the same everywhere: the IP list under
  a Needs review or History row, the range card and the source details. Each
  shows the service (for a repeat ban, the service of the earlier ban), lfd's
  reason and the accounts tried, in that order, under *Service · reason*.
  Before, the row list folded everything into one cut-off reason column, and
  the source details showed the reason only for *other*.

## 1.15.78 — 2026-11-11

- Durations are written the same way everywhere, in the panel, emails and the
  log: days, days and hours, hours, hours and minutes, or minutes (*7 d*,
  *1 d 6 h*, *1 h 30 min*). Before, the panel wrote a week as *168 h*, the
  measure-impact window rounded to whole hours, and messages wrote any
  duration that was not whole days or hours in seconds.

## 1.15.77 — 2026-11-11

- Needs review no longer suggests *Ban block (/24)* on a suspicious range or
  network row. A block is banned automatically at its own threshold and its
  singles then leave the row; the panel's own rule (60% of the row's IPs in one
  block) only matched blocks skipped by an allow entry, which have their own
  *Skipped* row. The narrower suggestion now always comes from the engine
  (the announced range).
- Every Needs review row keeps its actions in the **⋯** menu, like the other
  lists: the ban suggestions first (narrowest first), then IP card and Mute.
  Before, the narrowest suggestion sat on the row as a button while Mute was in
  the menu, and rows without a suggestion had only the menu.
- The *inside a country / provider ban* tag on ranges comes from the engine,
  checked against the ranges CSF itself loads for `CC_DENY` (zone files or
  ip2asn), instead of being guessed in the panel from the Team Cymru owner
  cache.

## 1.15.76 — 2026-11-11

- Suspicious range and suspicious network rows in Needs review are re-checked
  against today's bans with the same rule as the run, also when they come from
  the event log. Rows written before 1.15.75 whose singles all sit in one
  announced range no longer show up as a `/16` with *Ban network*.

## 1.15.75 — 2026-11-11

- **Suspicious ranges before suspicious networks.** Bans that pile up in the
  range their owner announces on the internet (`/17`–`/23`, from the IP
  lookup) are now reported as a *suspicious range*, with *Ban announced range*
  as the suggestion, instead of as a whole `/16`. New setting *Suspicious range
  threshold* (`THRESHOLD_PFX`, default 4 singles from at least 2 blocks).
- **A `/16` is flagged only when the bans spread.** The suspicious network
  check now counts each owner separately (bans of two companies sharing a
  `/16` are no longer added together) and needs at least two different
  sub-units: announced ranges, or blocks when the range is unknown. Banned
  blocks count as sub-units. Singles that all sit in one announced range no
  longer flag the `/16`. The run, the emails, Needs review, the weekly summary,
  the activity chart and the IP card all use this one count.
- The row button in Needs review is always the narrowest suggestion (block,
  then announced range, then network), in the same order as the range card.
  Before, the announced range was always hidden in the menu.
- The IP card shows the announced range's own count next to the network's.
- The suggested announced range on a suspicious network comes from the engine
  (the same one the email names) instead of being worked out again in the panel.

## 1.15.74 — 2026-11-10

- **A long run says why.** Each run now records the steps that took longer
  than two seconds, and the run-duration tooltip lists the longest ones
  (for example *sending notifications (email, Slack) 8 s* or *suspicious
  network (message, IP lookups) 11 s*). Before, only refresh jobs were named,
  so a run that waited on lookups or on the mail server looked long for no
  reason.
- Roadmap: a log page in the panel.

## 1.15.73 — 2026-11-10

Behaviour fixes: decisions the plugin took differently from what the firewall
actually does.

- **A country or provider ban only counts when CSF has its data.** CSF fills
  a country or ASN set from its zone file; without the file the set is empty
  and nothing is dropped (measured in CSF's code). The plugin then fell back
  to Team Cymru's country / ASN and treated the address as already blocked:
  the block was not banned and the suspicious-network warning was
  suppressed. The run, the IP card, the range card and the suggestion that
  the provider's port list is missing a service now use CSF's own data only.
- **Rules that run before CSF let CC_ALLOW through.** CSF accepts `CC_ALLOW`
  countries and providers at the very top of its input chain. The
  rented-server list rule and the ban guard run earlier (mangle) and did not
  know them, so traffic CSF allows could be dropped there.
- **Ban guard: a failed rule no longer leaves a half-built chain.** If an
  allow rule cannot be added (for example while iptables is locked), the
  chain is emptied instead of keeping the bans without their exceptions, and
  it is rebuilt on the next run. A missing ban rule is also rebuilt on the
  next run (before, the chain was marked as up to date).
- **Blocks that CSF removes because of its list limit are noticed in the same
  run.** When the run's own new ban made CSF drop older blocks
  (`DENY_IP_LIMIT`), the loss was not noticed at all; it is now watched and
  reported like any other. The list of blocks to watch is also saved on every
  run (it was skipped when another run was still looking up owners).
- **That report now reaches Slack too.** It was held back as if it had been
  sent separately.
- **An email that cannot be sent is retried.** It is queued and the next runs
  retry it for up to 24 hours; before, it was lost and the day's warning was
  not sent again.
- **A block that was over its threshold but not banned is counted in its
  network.** Its singles (skipped because of the allow list, or because the
  attacked service is already closed) used to be left out of both the block
  ban and the suspicious-network count.
- **A list that could not be downloaded is retried every hour** until it
  comes down, instead of waiting for the next refresh day.

## 1.15.72 — 2026-11-10

Consistency pass: questions that were answered in several places with
slightly different rules now have one answer, used by the run, the email,
the status page and the IP card alike.

- **Temp list read once, the way CSF reads it.** A line in `csf.tempban` means
  the ban is in place: lfd removes the line and the firewall rule together
  (measured in lfd's own code). The run, the status page, the weekly summary,
  the IP card, the range card and Measure impact used to read the file
  separately with different rules; an expired line that lfd had not removed
  yet was counted by some and not by others, and the IP card showed a negative
  time left ("-5422 min left"). It now says "expired, lfd is removing it".
- **Temp list usage is counted like lfd counts it.** `DENY_TEMP_IP_LIMIT` is
  compared with the number of lines; a ban on several ports is one line. The
  usage figure counted one line per port and could read higher than lfd's.
- **One count for temp singles and suspicious networks.** The block threshold
  for temp bans, the suspicious-network (/16) count, the IP card's block and
  network lines and the older rows in Needs review now use the run's own
  count. Older rows used to count permanent singles that are past the
  permanent single window and singles whose block was already over its
  threshold, so a row could stay while the run did not warn.
- **A permanent single past the window that is also on the allow list** no
  longer lowers its block's count a second time.
- **"Is the web closed?" includes HTTP/3.** A partial web ban closes UDP 443
  as well, but the check whether a country, provider or rented-server list
  ban already closes the attacked web service looked at TCP 80/443 only. It
  now also wants UDP 443 closed when the server listens on UDP 443.
- **Muting a range mutes everything inside it everywhere.** Needs review
  matched a muted range only when it was the exact same entry; muting a /24
  hid the email but its IPs stayed in the list one by one.
- **"Drops off the list on …"** for rows with allowed IPs is the time the row
  actually drops (last attempt + review days), given by the engine; mixed rows
  showed a date already in the past.
- **Old block bans**: the panel's old-ban count and **Remove old ones** use the
  engine's own rule (including *A tried block is not old*), not a fixed 30
  days.
- **Full allow** on the IP card is the engine's decision: an Imunify360 allow
  entry was taken as a full allow (no ban button), a `1:65535` in+out pair as
  a port allow. Temporary allows without a port follow their direction (`in`
  only or `out` only is not a full allow), as `csf -ta` sets them up.
- `tools/ban-leak.sh` lists ineffective bans from the same allow list as the
  rented-server list and the ban guard.
- History menu of a partial ban that is not enough offers **Change ban**, as
  the Needs review row does (it offered **Ban anyway**).
- A single IP's partial ban no longer prints `integer expression expected`
  in the status and run output.
- English panel: the server's own IP result was shown as `v_self`. Mail showed
  the raw service key `wout`. The provider list error appeared under the wrong
  field. The rented-server list rule check in the panel did not know the SMTP
  and mail reading services.
- Glossary: **Mute** (not Ignore), section name **Needs review** everywhere.
- Tests: the engine rules can be run against an older engine (`AG_ENGINE`),
  the text test finds unused engine messages, the settings test compares the
  panel's rented-server list rule with the engine's.

## 1.15.71 — 2026-11-08

- **The Imunify360 list is fetched as often as the setting says, and the run
  tooltip says so.** Reading Imunify360's own block and allow lists takes a
  few seconds (`imunify360-agent` is slow to start), so it is done every
  *Imunify list refresh* minutes rather than on every run. The age check had
  no margin: the list is read a few seconds into a run, so one interval later
  it was a few seconds short and the refresh slipped to the following run
  (with the default 60 minutes and runs every 15 minutes, every 75 minutes).
  A two-minute margin fixes that. The run that fetches the list now names it
  in the run-duration tooltip, so its longer bar is explained.
- Test: a rule that compared a range ban's remaining time accepted 7000–7199
  seconds and failed when the status was read in the same second as the ban
  (7200).

## 1.15.70 — 2026-11-08

- **Mail services follow the protocol and the server's own ports.** "Incoming
  mail" (25) and "Mail client" (465, 587, IMAP, POP3) are replaced by **Mail
  sending (SMTP)** and **Mail reading (IMAP/POP)**. Their ports are read from
  the server: the ports Exim and Dovecot are listening on, then
  `daemon_smtp_ports` in `exim.conf`, otherwise 25, 465, 587 and 110, 143,
  993, 995. An extra SMTP port added in WHM (such as 26) is now part of the
  SMTP service in bans, rented-server list rules, the IP card and the range
  card, instead of showing up as a bare port number. SMTP AUTH failures count
  as mail sending, IMAP and POP3 failures as mail reading. Bans and rules
  saved with the old services keep their ports and open in the new choices
  when edited.
- Port lists in port-limited lines are shown in numeric order.

## 1.15.69 — 2026-11-08

- **Rented-server lists and the ban guard no longer switch off briefly on
  every run.** Some iptables builds print the plugin's counting rule with a
  trailing space (`… --match-set ag_hits src `). The tools did not recognise
  it, decided the order in `mangle PREROUTING` was wrong, and on every run
  deleted their rule and inserted it again. Between the two steps the
  rented-server lists and the ban guard were not applied, so traffic they
  should have dropped could get through around each run. Trailing spaces
  are now ignored, the counter stays first, and when a rule really has to
  move it is inserted at its new place before the old copy is removed.
- **Port-limited lines appear once per address everywhere.** The IP card
  listed lfd's per-port lines one by one, in the result box and in the
  levels table, without reason or date, and the range card's IP table did
  the same in its "Now" column. They are now one entry per address and
  direction, with the services, the reason and the date, the same as the
  range card.

## 1.15.68 — 2026-11-08

- **Port-limited ban lines show each port once.** When some ports of a line
  belong to no named service (for example a mail client's 465 and 587 without
  its IMAP and POP3 ports), they were already written as "port 465, 587" and
  the full port list was then repeated in brackets. The bracketed list now
  only follows when every port has a service name.

## 1.15.67 — 2026-11-08

- **Port-limited bans in a range are listed, not just counted.** The range
  card said "4 port rules" for what was one IP banned by lfd on four mail
  ports. Port-limited `csf.deny` lines that the plugin did not write are now
  grouped by address, with the services they close, the ports, the reason
  and the date from the line's comment.

## 1.15.66 — 2026-11-08

- **Attempt counts say what they count.** Accounts tried now read
  "name (282 failed)" and web targets "site /path (3 blocked)" instead of a
  bare number, in the panel, the emails and the terminal; a range's ban window
  also says how many IPs tried the same account.

## 1.15.65 — 2026-11-08

- **A single-IP partial ban can be changed.** Active range bans → *Change
  ban* now also works for an IP banned on selected services: the IP ban
  window opens with the current choice, and the ban moves to other services
  or to a full ban. The menu also offers *Ban block (/24)* for single IPs.
- **History matches Overview for allowed IPs.** A violation row of an
  allowed, ignored or server IP no longer offers *Ban anyway* (for the
  server's own IP the window could only say it cannot be banned).
- **Clearer windows.** *Make permanent* no longer shows time limits; the
  attempts note in a ban window merges the same account tried from several
  IPs and only warns about customer accounts when accounts were tried (not
  for web addresses); *Unmute* says what changes; removing a single-IP
  partial ban says "this IP" instead of "this range".

## 1.15.64 — 2026-11-08

- **Lists are refreshed at a set hour.** The allowed-service lists, the
  rented-server lists and the check for sites behind a CDN are downloaded in
  the first run after the refresh hour (Settings → Sources and refresh,
  default 04:00 server time). Before, each refresh came exactly a day after the
  previous one, so the longer run moved a little later every day. Choosing
  *No set hour* keeps the old behavior.
- **The Run time chart says why a run took longer:** its tooltip names the
  lists refreshed in that run, how many times `csf -r` ran and for how long,
  and whether lfd was restarted. A list counts as refreshed only if its
  download succeeded in that run.
- **A list download that times out is reported.** When the download of the
  rented-server or allowed-service lists was stopped by its time limit, the
  previous successful status stayed in place, so a list that kept failing was
  never reported. Now each list is marked as failed, and the usual alert after
  the set number of days applies.

## 1.15.63 — 2026-11-08

- **QUIC.cloud is a built-in allowed service.** LiteSpeed's CDN and
  optimization service publishes its addresses at
  `https://www.quic.cloud/ips-v4`; choosing it keeps them allowed and up to
  date, instead of a hand-pasted list in `csf.allow` that goes stale.

## 1.15.62 — 2026-11-07

- **No firewall gap on the daily allowed-services update.** `csf -r` flushes
  and rebuilds every CSF rule; for a few seconds no ban works (measured with
  CSF 16.33). The allowed-services update ran `csf -r` whenever its list
  changed, so banned providers could reach the sites for those seconds. The
  changes are now applied to CSF's allow set (`chain_ALLOW`) directly: new
  addresses are added, removed ones taken out (unless another allow entry still
  lists them). `csf -r` is used only the first time the list is included, or
  when CSF does not use ipsets.
- Partial bans, removing a permanent or partial ban, changing a ban and saving
  the provider ban still need `csf -r`; their windows now say that no ban works
  for a few seconds while it runs.
- Fixed: `tools/services-allow.sh` failed when run by hand (an unset variable).
- Phone: the "Last 30 days" chart is right under the summary cards again
  (it had been moved to the very bottom), and the cards have one even gap.
- Phone: the IP card no longer scrolls sideways when it shows an announced
  range; each level's state and button sit under its range. The Watched list
  shows the owner on its own line instead of cutting it next to the time-left
  bar, "Show more / Show all" stay together, and durations no longer break
  between the number and the unit.
- Very narrow phones (320–360 px, or larger text): the tabs and the run chart
  fit, the review list puts the state badge under the address instead of
  cutting the address, and long allow comments wrap instead of widening the
  card.
- Fixed: the Settings save bar was drawn shifted to the right for a moment
  each time it appeared (its opening animation dropped the centring), going
  off-screen on phones.

## 1.15.61 — 2026-11-07

- Fixed: on the Overview, the Muted list pushed each row's end date and its
  ⋯ menu out of the card once the owner was shown. The owner now sits on its
  own line under the row.
- Fixed: the IP card split level names in the middle of a word ("Announced
  range", "Provider" in Turkish).
- Fixed: the "Singles" column header did not line up with its numbers (the
  empty sort arrow took space on the right).
- Fixed: "Most blocked providers" could show a cut reason such as
  "1206) triggered" for bans from CSF's temp list.
- Allow comments: CSF's date suffix is dropped and long comments are
  shortened at a word with "…" (they were cut at 80 characters, leaving
  "… - S").
- A block that Team Cymru returns no provider for (the range is not announced)
  now says "no provider" instead of a bare "—" that looked like "not looked up
  yet".
- Provider names are the same on every list (banned providers, the provider
  ban list and its history now use the same name as the other lists, with the
  country flag); History shows the owner on manual bans and removals too.
- The IP card no longer offers *Ban IP* for an IP allowed on every port (CSF
  refuses the permanent ban and a temporary one would not work); *Remove allow*
  is shown instead.
- The timed range ban window says "for 1 hour" etc. in its title and text
  instead of "permanently" and "do not delete".
- The range card's owner uses the same flag / AS badge / name layout as the
  lists; a partial ban result no longer mentions single bans when there are
  none.
- The note help in the Allow window shows the characters that can not be used
  in a readable, spaced form.

## 1.15.60 — 2026-11-06

- **Allow an IP** from its IP card (Whitelist → *Allow…*): with no end
  (written to csf.allow, with an optional note) or for 1 hour to 7 days (CSF's
  temporary allows). The allow comes before every ban, including the
  rented-server lists and the ban guard, which are refreshed right away. CSF
  removes the IP's permanent single ban from csf.deny when allowing it (a ban
  marked "do not delete" stays, but no longer works); the window says so.
  *Remove allow* deletes the IP's own csf.allow line or its temporary allow;
  allows from included files (allowed services, Imunify360…) are not touched.
- **Timed range bans**: blocks (/24), networks (/16) and announced ranges can
  be banned for 1 hour to 7 days ("Everything" only). A timed ban leaves the
  bans, watches and partial bans inside in place, so the range is back to how
  it was when the time is up. It is listed as a manual ban with the time left;
  *Remove ban* lifts it early.
- History shows the duration of manual bans and allows, the note and whether
  the permanent ban was lifted.
- Fixed: CSF's temporary allows (`csf -ta`, csf.tempallow) were never counted
  as allows: the IP card said "none", a banned IP with a temporary allow was
  not shown as "Ban not working" and still counted towards block thresholds. A
  port-limited temporary allow counts like a port-limited csf.allow line.
- The note of an allow added from the panel shows next to the allow on every
  screen.

## 1.15.59 — 2026-11-06

- Port lists are written by service name on every screen ("Web", "Web, SSH",
  "port 8080, UDP 53"): banned providers, the IP card's result and wider
  levels, range cards, country and CSF port lines. Some places still printed
  raw "TCP 80,443 · UDP 443" while others said "Web".
- Fixed: a partial-ban result said "Other connections (SSH, mail…) are open"
  even when SSH was among the closed services.
- Dates in the IP card ("watched since") and range cards ("added") use the same
  format as the rest of the panel instead of "2026-11-06" / "15.05.2026".
- On phones, the provider row's *Details* button no longer stretches across
  the card (a style rule still pointed at the button's old name).
- A rented-server list with no offending IPs shows *Details* in the link
  colour, not the warning colour used for violation counts.
- On phones, a summary card with no change no longer shows a lone "—".
- Owners: a cached owner past its refresh time is still shown and refreshed by
  the next runs (it used to be dropped, so blocks looked up around the same
  days all showed "—" until refreshed 50 per run). Partial bans (manual /32
  included), temporary range bans and muted entries now get their owner looked
  up and shown; *Muted* rows show the owner. When the IP card's live lookup
  finds a different owner than the cache, that block is refreshed first.
- IP card *Wider levels*: zero counters are not written ("0/3"), the country
  badge is only on the *Country* row, the provider row has *Ban provider…*
  like the block and network rows (or *Open on the Providers tab* when it is
  already banned), the rented-server row opens the Providers tab, and the
  registry date uses the panel's date format.
- No horizontal scrolling: tables wrap long text in narrow cards instead of
  becoming sideways-scrolling boxes, and the level names in the IP card wrap.

## 1.15.58 — 2026-11-06

- The *IP lookup* card also moves right under the summary cards on tablets and
  narrow windows (wherever the Overview drops to one column), not only on
  phones. On wide screens it stays at the top of the right column.

## 1.15.57 — 2026-11-06

- Fixed: the ban history could record a temporary ban as one second longer
  than it was (7201 s for a 2-hour ban) when lfd wrote its log line a second
  after the temp-list entry: the start came from the log and the end from the
  list. When the ban is in CSF's temp list, both now come from the list.
- Fixed: the rented-server layer summary at the top of the Providers tab still
  read the old shared ports ("Web only") although each list has its own rule
  since 1.15.50. It now shows the lists' saved rule, or "The lists have
  different rules".

## 1.15.56 — 2026-11-06

- The provider ban's shared port list is now picked as services (Web, SSH,
  FTP, cPanel, mail, DNS) plus other ports, in the same picker as range bans
  and rented-server lists, with a badge for how many IPs from the port-list
  providers hit each service. The card shows the list by service name and the
  exact value written to CSF. When those providers hit a service the list does
  not block, the card offers to add it in one click.
- The shared port list can hold up to 50 entries per protocol (was 15): CSF
  adds one rule per entry, and cPanel alone has 10 ports.
- Fixed: the panel's service-to-port map had 6 cPanel ports and 4 mail sync
  ports, while the engine blocks 10 and 6. A service could be shown as blocked
  while some of its ports (2077–2080, POP3 110, IMAP 143) were open.
- The provider hints ("violations outside the web too") now compare against
  what the shared port list actually blocks, not against web only.

## 1.15.55 — 2026-11-06

- On phones the *IP lookup* card now sits right under the summary cards on the
  Overview, instead of below all the lists.
- Durations no longer end in "0 min" ("1 h" instead of "1 h 0 min"), and the
  ban length choices of the IP ban window read "1 d" and "7 d" instead of
  "24 h 0 min" and "168 h 0 min".
- Fixed: a single-IP ban placed and removed from the panel between two runs
  disappeared from the IP's ban history. The plugin's own ban and unban events
  now go into the history with their exact times, and a ban removed from the
  panel ends at the moment it was removed ("removed before it expired").

## 1.15.54 — 2026-11-06

- Fixed: the IP card stopped with "shortName is not defined" for any IP whose
  provider (ASN) was known, so the card showed only its error line.
- The *Wider levels* table always has a *Country* row (with "no country ban"
  when there is none), like the provider row.
- The country code is no longer written twice (the badge plus ", US" at the
  end of the name) in the IP card's owner line, the country row and owner cells
  whose name came in the raw "HANDLE - Name, CC" form.
- Errors caught while drawing a card or a list are also written to the
  browser console, so they are not lost behind the on-screen message.

## 1.15.53 — 2026-11-06

- **IP card, new layout:** *This IP* (result, its own ban, Ban IP / Remove
  ban, To check, whitelist, mute, ban history, attempts) · *Wider levels* — a
  table with one row per level the IP is in: block (/24), announced range,
  network (/16), country, provider and rented-server list, each with its state
  (banned how, or how far from the threshold: permanent singles, temp bans at
  the same time, bans counted in the network) and its own ban button · *Who*.
  Before, only the block's threshold was shown and the bans covering the IP
  were one mixed list.
- **Screens refresh after an action.** After a ban, an unban, a mute or saving
  provider settings, the current state of every IP in an open Measure impact
  result and in open source details is read again (the same calculation,
  without reading the logs again). Before, the result kept showing the old
  state until the page was reloaded and measured again.
- **Fix:** a ban added by hand with a free comment such as "spam" was shown
  as an incoming mail violation. General words (spam, smtp, dns, http…) now
  count only in lfd's own lines; a hand-written comment is "other", and the
  source details table shows the comment itself.

## 1.15.52 — 2026-11-06

- **Ban a single IP from its IP card.** **Ban IP** opens the same picker as
  a range ban, with *Everything* (permanent, or temporary for 1 hour, 6 hours,
  1 day or 7 days, both directions) and *Selected services* (permanent partial
  line, UDP ports included). The same checks as a range ban apply: not this
  server's own IP, not an IP that is already banned or covered by a permanent
  range ban, and a whitelisted IP only after confirming. The service chips
  show the services in the IP's ban history. An IP with its own ban (single,
  temporary or partial, whoever set it) gets **Remove ban** instead.
- Measure impact shows per bucket how many requests came on TCP 80 and 443,
  so it is visible what a rule stops and what still gets through.

- The summary in **What to block** wrote UDP extra ports as "port 443,
  443/udp"; it now says "port 443, UDP 443" like the rest of the panel.
- **Measure impact counts ports 80 and 443 apart** (`-ssl_log` files are
  443). A rented-server list that closes only 443 had all its requests shown
  as "open now"; requests on a port the list closes now count as already
  blocked.
- The save confirmation showed the rented-server rule as its raw setting
  (`CLOUD_MODES`, `aws=svc::443,443/udp`); it now has a name and reads
  "AWS: Blocked: port 443, UDP 443".

## 1.15.51 — 2026-11-06

- **UDP in "Other ports".** Everywhere ports are picked (manual range ban,
  *Everything except*, rented-server lists) the extra ports box now takes
  UDP too: `443/udp`, `30000-30100/udp`; a port without a suffix stays TCP
  (`443, 443/udp` is both). HTTP/3 runs on UDP 443, so closing only TCP 443
  left it open. The **Web** chip already covered TCP 80, 443 and UDP 443, and
  **DNS** both TCP and UDP 53. Summaries and the IP card show them as
  "UDP 443".
- **Fix:** saving **What to block** for a rented-server list did nothing in
  1.15.50 — the engine did not take the new `CLOUD_MODES` setting and replied
  "Nothing changed". A check now makes sure every setting the panel saves is
  one the engine writes.
- **Fix (source details):** a rented-server list brought back only in the
  draft, not saved, said "the rented-server rule is on". It now says the list
  is not saved and blocks nothing yet, with the rule it will get; a saved list
  with an unsaved rule change shows both.

## 1.15.50 — 2026-11-06

- **Rented servers: what to block, per list.** Each box has its own rule,
  set with **What to block** — the same picker as a manual range ban:
  *Everything*, *Selected services* or *Everything except* the services you
  keep open (for example a list where only port 80 should stay reachable).
  The chips show how many offending IPs from that list hit each service. The
  former shared port list for all rented-server lists is gone; a list you
  have not set keeps the ports it had, so nothing changes until you choose.
  Only new incoming connections are dropped in every mode: connections this
  server opens to those addresses are never cut, so the picker shows no
  outgoing services here.
- Every screen follows each list's own rule: the IP card, the range ban
  window, Measure impact (requests from a list that leaves the web open are
  not counted as already blocked), provider coverage, the weekly summary and
  the source details. The details table now says when an IP is in the list
  (or provider ban) but the service it hit is still open ("SSH open"), and
  suggests changing the rule for those services.
- The manual range ban window and the rented-server rule use one shared
  picker (modes, service chips, summary, hints).
- `tools/cloud-ban.sh`: lists with the same rule share one ipset; with more
  than one rule each gets its own set (`ag_cl1`, `ag_cl2` …, while `ag_cloud`
  stays the union), and *Everything except* runs in its own chain.
  `tools/ban-leak.sh` reads the per-set rules.

## 1.15.49 — 2026-11-06

- Measure impact, note under the results: a rented-server list no longer gets
  the provider's "before banning" note, and a banned provider gets "requests
  from before the ban are included" only when the ban is younger than the
  24 hours measured.

## 1.15.48 — 2026-11-06

- **Fix (source details):** an IP that is allowed on every port (an allowed
  service such as GPTBot, or your own full allow in `csf.allow`) showed as
  "banned permanently", while its IP card said the ban does not apply. CSF
  applies the allow before every ban, so the table now says
  "allowed: bans do not apply".
- Source details for a rented-server list: the request measurement speaks of
  the list, not of a provider, and no longer suggests banning (the list rule
  is already set on the box). The ban breakdown under the measurement is gone
  from the details window; the IP table above it already shows every ban and
  its current state, and the two breakdowns counted different things (IPs and
  bans).
- The service column of the details table uses the same names as the count
  line above it.

## 1.15.47 — 2026-11-06

- **Source details, one window for providers and rented-server lists.**
  **Details** on a provider row and the offending-IP count on a rented-server
  box open the same window: how the source is banned now, the number of
  offending IPs by service, which ports would cut them, and a table of the IPs
  (IP, service, last record, where it was recorded, what covers it now:
  single, temp or range ban, or the provider / list ban itself). The last
  24 hours of web requests are measured only on request, and now work for a
  rented-server list too.
- The offending-IP count on a rented-server box now counts the same sources
  as the details (event log, single bans in `csf.deny`, the temp list), and
  its tip names them.
- On a phone the details table shows the record and current state under the
  service instead of in columns that did not fit.
- New command `--src-ips ASnnn|cl:list` prints that IP list as JSON.

## 1.15.46 — 2026-11-05

- **A filter and a page link for every source** (rented servers and allowed
  services alike). A JSON list can be filtered by field: `service=EC2`, several
  conditions with `&` (`service=EC2&region=eu-north-1` takes one AWS region);
  a plain text or CSV list by line text (`~,US,`). A condition may be met by
  the object itself or by one that contains it (Oracle: `region=eu-frankfurt-1&tags=OCI`).
  If the address is a page rather than a list, a link pattern (`*` matches
  anything) finds the list on it; relative links on the page work too
  (Cloudflare's IP page). With no filter every IPv4 range at the address is
  taken, as before.
- The built-in AWS and Azure boxes now use the same filter
  (`service=EC2`, `name=AzureCloud`, and for Azure the link pattern on
  Microsoft's download page) instead of fixed code; their result is the same
  ranges. The filter and pattern show in the box's **Address** editor, can be
  changed and reset, and serve as an example for boxes of your own.
- **Fix:** the panel refused saving a source with a page link pattern (`*`).
- `tools/filter-check.sh` checks the filters on a live server (download only, nothing written to the firewall).

## 1.15.45 — 2026-11-05

- **Build a box like the built-in ones.** A new box now takes a title (any
  text), an optional description and as many sources as you like, each with its
  own title, in one step (**Add a source row**). Titles and the description can
  be changed later under **Address**. Internal names are made from the titles
  and are never shown. Titles are kept in the new `SRC_LABELS` setting.
- **Measure impact, is the ban working:** when the ban is older than the 24
  hours of logs the check reads, the text now says so ("The ban was set 5 days
  ago; in the last 24 hours no requests …") instead of implying the whole time
  since the ban was checked. The hint explains what an open address is.

## 1.15.44 — 2026-11-05

- **Rented servers and allowed services: every list is a box you can shape.**
  The built-in lists are only a starting set. Built-in and your own lists now
  look the same: a box with one or more sources (shown as chips when there is
  more than one), its download addresses under **Address**, and a remove
  button. You can add a source to any box (a fifth Google list, or your own
  regions of a provider), remove a source or a whole box (built-in ones too),
  and bring removed built-in boxes and sources back from **Add list** /
  **Add service**, which also starts a new box from a name and an address. The
  separate "Extra lists" / "Extra addresses" text boxes are gone; existing
  entries show up as boxes. The settings keys are unchanged (`box--source|url`
  puts a source into a box); up to 50 own sources per card, names up to 60
  characters.
- **Fix:** changing the address of one built-in source dropped the changed
  address of any other source.
- List names read the same on every screen ("AWS EC2 · eu-north-1" instead of
  the internal name).

## 1.15.43 — 2026-11-05

- **Wording:** the most blocked providers list said the reason of a
  provider's bans was unknown because they predate the event log; that cause
  was not established. It now says "no reason recorded", and its hint names
  where the plugin looked (single-ban notes in csf.deny, ban history, event
  log). A /16 row in "To check" whose violations map to no service now says
  "service not in the reasons" instead of "service unknown".

## 1.15.42 — 2026-11-01

- **Fix: Turkish mode lower-cased "I" as dotless "ı".** With the plugin
  language set to Turkish, the Turkish character rules turned "IMAP" into
  "ımap" and "IT" into "ıt". Ban reasons with a capital I ("Failed IMAP login",
  "[LF_DISTATTACK]", "IP") were classified as "other", country codes with an I
  (IT, IN, IR, ID, IE, IL, IQ, IS) did not find their CSF zone file or set, and
  case-insensitive matches missed. Dates and texts stay Turkish; only the
  character rules now follow the standard (C.UTF-8) ones. This also makes the
  1.15.41 "reason not recorded" count work in Turkish mode.

## 1.15.41 — 2026-11-01

- **Measure impact, bans of this provider:** a block ban whose csf.deny
  comment carries no violation reason and that is not in the event log is
  counted as "reason not recorded" instead of "other". A comment with an lfd
  reason (such as sshd or ModSecurity) counts under that service.

## 1.15.40 — 2026-11-01

- **Faster status:** the server's own IP in "To check" no longer scans the mail
  logs on every refresh (slow with large mail logs). Its attempts come
  from the same 10-minute cache as the IP card, so the row now also lists SSH,
  FTP, cPanel and web attempts, not only mail accounts.

## 1.15.39 — 2026-11-01

- **Measure impact, crawl signs:** a user agent shared by 10 or more IPs counts
  as a crawl sign only when those IPs behave like crawling (at least 5 requests
  per IP on average, or half of them visit 3 or more sites). Real visitors
  behind a VPN shared one common phone browser's user agent across many IPs
  with a couple of requests each and were counted as crawling.
- **Measure impact, bans of this provider:** a block ban's service comes from
  the violations it was based on (event log) instead of "other".

## 1.15.38 — 2026-11-01

- **Fix: returning to the tab froze the page for a few seconds.** With data
  older than 70 seconds every button and menu was disabled until the new
  status arrived, which takes several seconds on a busy server. Tabs, menus,
  cards, filters, pages and measurements now work at once; only actions that
  change something (ban, remove, mute, save, run) wait, with a short notice.
- **Fix: opened sections closed by themselves.** The page is redrawn on every
  refresh (once a minute); expanded sections such as Measure impact's lists
  collapsed each time. Their open or closed state is now kept.
- **Measure impact:** the examples under "requests after the ban" list only
  requests after the first 2 minutes; requests made while the ban was being
  saved were shown under "the ban is working" and read like a failure. The
  rented-server box is left out when no request came from those addresses.

## 1.15.37 — 2026-11-01

- **Fix: a NUL byte in a log hid every later line.** A log file with a run of
  NUL bytes (left by logrotate's copytruncate or after a crash) made `grep`
  print "binary file matches" instead of the matching lines, so lfd, mail and
  site log entries after that point were silently ignored (an allowed IP whose
  ban did not work could show as "ignored by lfd"). Logs are now always read
  as text.
- **Measure impact: crawl signs.** For the open addresses: clients that name
  themselves as crawlers, user agents shared by many IPs, IPs visiting several
  sites, IPs that ask only for pages, and requests to form and API endpoints.
  When most successful requests carry these signs, the verdict suggests a
  ModSecurity rule for the crawler's user agent instead of a provider ban.
- **Fix: Measure impact said "not banned now" for addresses a provider ban
  covers.** Each IP now shows the provider ban (port list only or everything),
  a country ban, an active rented-server list and port lines in `csf.deny`,
  the same as its IP card; the IP card's "watched" and the list no longer seem
  to disagree. Port lines wider than `/8` (a rule that closes a port for
  everyone) are not counted as a ban, as on the IP card.
- **Fix: "the ban did not stop these requests" right after saving.** Requests in
  the first 2 minutes after the ban was saved are no longer counted against it;
  the latest requests after the ban are listed with time, IP, site and code.
- **IP card: country and provider bans from CSF's own data** (lfd's zone files,
  else CSF's ASN data), the data CSF applies the ban with. The owner line comes
  from Team Cymru and can differ; a provider ban was not shown when lookups were
  off or Team Cymru named another ASN.
- **The range card and the "suspicious network" decision use CSF's own country
  and ASN data too**, the same as the IP card: a range inside a banned provider
  showed no provider ban when lookups were off, and a suspicious network whose
  IPs were all inside a banned provider could stay in Needs review.
- **Range card IP table:** an IP without a single ban shows what still covers it
  (provider or country port list, rented-server list, the range's own partial
  ban, a port line) or that it is allowed or ignored, instead of "not banned".
  The note about allowed IPs is no longer repeated when the range's own Needs
  review row already lists them.
- **IP card:** the block status says when the block is skipped because of an
  allow entry (and which one), instead of "if it is whitelisted…"; an IP whose
  range is in Needs review shows that row. The generic "Team Cymru can differ"
  note is replaced by a note only when Team Cymru and CSF's data really differ.
- **One colour for "not banned because of an allow or ignore entry"**: allowed,
  ignored, server-IP and "ban not working" rows used the same amber as
  suspicious networks; they now share the colour of *skipped (whitelist)*.
- **Measure impact:** states shared by every listed IP are shown once above the
  table; crawl signs no longer say "the IPs change" for a crawler seen on one
  IP, and "user agent" and "crawler" are no longer the same word in Turkish;
  a repeat ban with no service record reads the same as on the Most blocked
  providers card.
- **History and the settings history are paged** (20 per page, like the other
  lists) instead of growing with **Show more**; the last page loads older
  entries from the event log.
- **Fix: on phones a long badge cut the range in the Active range bans list**
  ("173.239.240.0/24" showed as "…/2"); the address column now always fits the
  address.
- **Fix: Measure impact on phones squeezed the request column to a few
  letters** when IP states had their own column; on phones the states now sit
  under the request.
- **Fix: a watched block whose watch had run out still showed as watched**
  (with "0 days") until the next run removed it, while runs already treated it
  as not watched. The list, the IP card and the range card now use the run's
  rule; the last day reads "under a day".
- **Range card of a watched block** offers the list's actions (make permanent,
  stop watching) and no longer says "only the bans inside it are closed" when
  there are none.
- **Rented-server and allowed-service lists** say when their last download is
  older than the refresh period (refreshing happens in runs).
- **"Mail sync" is now "Mail client"**: the group covers sending (SMTP AUTH,
  465/587) as well as IMAP and POP3, and a failed SMTP login read as "sync".
- **Fix: "Runs happen on schedule" when the plugin's crontab line was missing.**
  The status band now says runs are not scheduled and how to fix it.
- **Fix: rented-server lists that were on but not loaded in CSF showed "0
  ranges" with no warning**; the Providers tab now says the addresses are not
  closed right now (the next run sets the list up again).
- **Stop watching** says how many days of watching are left; the Watched list
  shows "under a day" instead of "0 days". **Remove ban** says when the ban is
  older than the event log (why it was set is not recorded), as the range card
  does.
- Ranges written in the IP card and the range card open their card; the ban
  history explains a missing removal time once under the table instead of on
  every row; texts that guessed a cause ("the address may have changed", "may
  be incomplete") now say what is known or what to check.
- **Partial-ban suggestion** says how many violations have no service on record
  instead of saying "only these services".
- **Measure impact counts your own full allows in `csf.allow`** as allowed
  addresses (they were counted among the requests a ban would cut).
- **More facts where you decide:** the range ban window and range card say
  whether the range is muted, whether its ban was removed by hand before, and
  which accounts its IPs tried; *Stop watching* says how many singles the block
  has against the thresholds; *Remove ban* says when a wider ban, a provider ban
  or a rented-server list already closes the same; adding a service allow for
  a banned IP asks first; successful POSTs show each IP's current state.
- **Fix: manual ban reported an allow entry when the whitelist could not be
  checked.**
- **Fix: `tools/asn-profile.sh` counted every request three times** on cPanel,
  where the domlog directories are links to one another; it reads the first
  one found.

## 1.15.36 — 2026-11-01

- **Measure impact shows every IP's current state, not only single bans.** An
  address inside a range ban (`/24`, `/16` …, permanent or temp — the plugin's
  temp block ban included) or in a block that is being watched after a temp
  block ban read as "not banned now"; seeing it needed the IP card.
- **`tools/asn-profile.sh`** (read-only): a provider's web requests of the last
  24 hours, to tell browsers from crawlers: pages against files (css, js,
  images, fonts), distinct addresses per IP, the busiest minute, user agents and
  how many IPs share them, the most requested pages, sites, and requests for
  robots, sitemap, wp-json, xmlrpc, wp-login, `.env`, `.git`.
  `bash tools/asn-profile.sh 9009`.

## 1.15.35 — 2026-11-01

- **Fix: lists and CSF's ASN data were refreshed up to a day late.** The
  rented-server lists, the allowed-service lists and CSF's ASN data were
  checked only once a day, on the day's first run: when the period ran out
  later that day (or a list was refreshed by hand during the day) the refresh
  waited for the next day, so a 25-day setting meant 26–27 days. Each of them is
  now checked on every run and refreshed on the first run after its period is
  up. If lfd cannot download the ASN data, the old data is put back and the
  next try waits 12 hours.
- **Providers tab:** says how old CSF's ASN data is and either how long until it
  is refreshed or that the period is up and it is refreshed on the next run
  (no more "on the first run of" a date).
- **Ban history from the event log.** Single bans that the event log recorded
  (suspicious network warnings, block bans, manual bans) but lfd's log no
  longer holds are added to the ban history as "banned at this time" (start and
  length not recorded), when no real record covers that moment. They count for
  the provider ranking and show on the cards; the temp threshold and the open
  services after a partial ban do not use them.
- **Fix: on phones the time in History stuck to the text** ("10 times31.10
  12:58"): the separator was dropped whenever the details were plain text.
- **Fix: "Server IP" was said twice** in a History row and in the mail for a
  violation from the server's own address ("Server IP · … · whitelist: server
  IP").

## 1.15.34 — 2026-11-01

- **Fix: the refresh day of CSF's ASN data could be a past date.** When the
  day had passed (the day's tasks had already run), the Providers tab showed
  it anyway; it now shows the day it will actually be refreshed.
- **Record keeping: the ban history line separates bans still in place** (kept
  while they last) from ended ones, whose oldest is shown; before, the oldest
  record could be an old ban still in CSF, older than the history period.

## 1.15.33 — 2026-11-01

- **Ban history.** Every run records the single bans since the previous run
  (from lfd's log, the temp list and `csf.deny`) with when, how long and why,
  and keeps the record after the ban ends: a temp ban that expires, an old line
  CSF drops when the list is full and a rotated lfd log no longer lose the
  reason. A ban that leaves the list before its time is recorded as ending at
  that run. Kept for 90 days by default (*Settings → Server → Record keeping*,
  at least the permanent single window); the first run fills it from lfd's log
  archives.
- **What reads it:** the temp threshold (a temp ban removed early no longer
  counts for its full time), the IP card's new *Ban history*, the range card's
  IP table (bans that ended show their reason), the service behind a
  PERMBLOCK (the earlier temp ban; the separate cache and the scan of every lfd
  archive are gone), the open services after a partial ban, and the provider
  ranking (temp bans that expired now count).
- **Permanent single window.** Permanent singles older than 90 days by
  default (by their date in `csf.deny`) no longer count toward the block and
  network thresholds or the provider ranking; they stay banned in CSF and are
  removed with the others when their block is banned. Lines without a date
  count. The IP card says how many of a block's singles are outside the window.
  *Settings → Ban rules → Permanent single window*.
- **Fix: a PERMBLOCK's trigger tag** (`[LF_SSHD]`) is kept with the ban, so its
  service is known even when only the PERMBLOCK line was logged.
- **Fix: a range under its own temp block ban read as "partly banned, SSH
  open".** The range card counted only a covering permanent ban as closing
  the whole range; its own block ban (permanent, or temp while it lasts) now
  does too, and the IPs in it show as closed by the range ban.
- **Ban history on the cards:** a temp ban removed before its time shows lfd's
  duration and when it was removed; a single that left the list because a block
  ban took it over says so; IPs in a range card that come only from the history
  show the date of their last ban.
- **Fix: column headers aligned differently from their cells** in Measure impact
  when the *Now* column is hidden (the last column was right-aligned whatever
  it held).

## 1.15.32 — 2026-10-31

- **Temp threshold no longer depends on how often the run starts.** A block
  got its temp ban only if a run saw enough temp singles in the temp list at
  that moment; temp bans that started and ended between two runs, or
  overlapped only briefly, were missed. Each run now looks at every temp ban
  since the previous run — the ones in the temp list and the ones lfd logged
  with their duration (`*Blocked in csf* for N secs`) — and counts the largest
  number in a block banned at the same moment. Each ban counts for the time lfd
  gave it, whatever `LF_TRIGGER` / `LF_*_PERM` / `CT_BLOCK_TIME` say on the
  server. The IP card, the threshold preview in Settings and the suspicious
  network count use the same count. The first run after updating starts
  counting from that moment.
- **Settings say what the thresholds count**: permanent singles while they
  stay in `csf.deny` (no time limit), temp singles for their ban time; the temp
  threshold shows lfd's temp ban time on this server.
- **Measure impact: one window at a time, named.** Opening a measurement (or
  *Ban…* from the busiest list) closes the others, and each window names its
  provider; an old measurement left open under another provider read as if it
  belonged to the new one.
- **Is the provider ban working?** For a banned provider the measurement counts
  separately what reached the sites from open addresses after the ban was set.
- **Fix: "N IPs banned in the last N days" counted every event that mentioned
  the provider** (suspicious network warnings too) and the window ran from the
  first one. The events are now listed by kind and date. "Last violation" (the
  newest ban still in CSF) is gone, and the CSF ban sentence is shown once.
- **Fix: a ban was marked "already closed by the rented-server list" whatever
  its service.** The list closes web ports only; bans for SSH, mail or an
  unknown service close more and now count as doing the work. Block bans
  inside a list are no longer dropped from the busiest providers count.
- **Bans one by one**: the IPs and ranges open their card; a range ban without
  a date in `csf.deny` takes it from the event log; the *Now* column is shown
  only when the rows differ.
- **Fix: CSF's ASN data was refreshed a day late** (on day 26 with the 25-day
  setting). The panel shows the day it will be refreshed.
- **Summary cards always compare with 7 days ago.** They followed the 7 / 30
  day choice of the activity chart below them, and when the oldest run record
  was newer than the period they said "since install" although the record was
  only the oldest one kept. The chart choice now changes the chart only.

## 1.15.31 — 2026-10-30

- **Measure impact, clearer.** The IPs in the lists open their IP card like
  everywhere else; the *Now* column is shown only when some address is
  actually banned (it said "not banned now" on every row); in refused-request
  and POST examples the IP is set apart and clickable instead of looking like
  part of the path, and long lines wrap instead of cutting off the IP. The
  advice about services you recognise is given once.
- **Fix: on phones the provider row's *Port list / Everything* choice was
  covered by *Measure impact*.** The choice now gets its own line when the
  row is too narrow.
- **Fix: with the WHM menu open, the Overview's two columns did not fit.**
  At about 1120 px the content area is ~880 px, the left column's tables
  overflowed and a row's ⋯ button covered the right column. The two columns
  now stack whenever the content area is 1000 px or narrower.
- **Fix: card tables lost their headers on phones** (range card, measure
  impact). They scroll sideways and keep their header row.

## 1.15.30 — 2026-10-27

- **Fix: a failed rented-server list refresh waited a day.** The daily jobs
  were marked done for the day even when the list refresh that was due could
  not run, so the next try came the next day. Now the day stays open and the
  next run tries again.

## 1.15.29 — 2026-10-27

- **"Ignore" is renamed "Mute".** Hiding a *Needs review* row (and its
  emails) was called *Ignore*, the same word CSF uses for csf.ignore and
  IGNORE_ALLOW, so "Ignored" could mean either. The plugin's action is now
  *Mute* (*Muted* list, *Unmute*, History "Muted / Unmuted"); "ignored" in the
  panel, mails and log now only means CSF / lfd ignoring an address. Settings,
  files and existing mutes are unchanged.
- **Fix: the rented-server list refresh was marked done when it was skipped.**
  When the refresh could not run (no `ipset` in cron's path, before 1.15.28),
  it was still marked done for the day, so the lists were not downloaded and
  the next try waited another day. It is now marked only when it ran.

## 1.15.28 — 2026-10-27

- **Fix: cron runs skipped the firewall upkeep.** cron starts the plugin with
  `PATH=/usr/bin:/bin`, where `ipset` and `iptables` (in `/usr/sbin`) are not
  found, so runs from cron silently skipped refreshing and repairing the
  rented-server lists, the hit counter and the guard rules; only runs started
  from the panel or a shell did them. The plugin now adds `/usr/sbin` to its
  path.
- **Range card, simpler.** The result and every action (ban the range, the
  suggested narrower range, remove the range's own ban, ignore) are at the
  top. One table lists every IP in the range with its state now (permanent,
  temp with time left, not banned, closed by a block or range ban), service
  and reason; it replaces the services table, the single/temp list and the
  "not banned now" list, which repeated the same IPs. The note on bans older
  than the event log appears once.
- **IP card:** the *Needs review* entry comes right after the result, its
  *Ignore* button sits with the ban buttons, and the allow source is not
  repeated when the *Whitelist* section already shows it. Hostname is hidden
  while lookups are off.
- **Clickable looks clickable.** Addresses and ranges in every list are blue
  and underlined, text links are underlined, and the secondary buttons
  (*Ignore*, *Show more*, *Copy*…) have a border.
- **Nothing cut off:** addresses and ranges are never shortened (the
  *Ignored* list and the ban tables cut them before), and summary card titles,
  the *Why* column and service tile notes wrap. On phones card tables keep
  their headers and scroll sideways instead of turning into stacked rows.
- **Notifications:** the events table spans the card and says under each
  event when it is sent, instead of a paragraph above it. When Slack is not
  set up in WHM its column is dimmed. Mail and Slack intros are one sentence.
- **Shorter texts** across Settings, the *Needs review* and *Active range
  bans* intros, the remove and ignore dialogs, and the glossary.
- Smaller fixes: a filter chip equal to *All* is hidden; *Watched* shows just
  the days; History rows use ▸ / ▾ instead of + / −, don't repeat the row's
  own IP in the allow entry, and show provider-ban removals in grey; the
  Providers tab no longer lists the banned providers twice; settings history
  shows display names for retired settings and list sources; lfd's raw
  repeat-ban line is shown as "Repeat ban (PERMBLOCK)".

## 1.15.27 — 2026-10-26

- **Restored single bans count like any single ban.** In 1.15.26, after a
  block ban was removed by hand, only bans that came later counted towards the
  block's threshold, so restored singles were ignored. Now the choice in the
  remove dialog decides: restored singles count again (a block with 2 restored
  is banned when 1 more comes, at a threshold of 3), and unchecked ones are
  gone. When the singles to restore meet the threshold by themselves, the
  dialog says the block is banned again on the next run.

## 1.15.26 — 2026-10-26

- **Removing a block ban can restore the single bans it replaced.** When an
  automatic block ban is removed by hand, the confirm dialog offers to put
  back the single bans it rests on, with their reasons. The option is on by
  default and lists each IP. Before, those IPs were fully unblocked with the
  block, and lfd started counting them from zero. Restored singles go back to
  the permanent list with their original reason and a note. They do not get
  the block banned again: after a manual removal, only bans that come later
  count towards that block's threshold. IPs already banned, covered by another
  range ban, or in the allow list are not restored. The *Remove covered bans*
  action on the Providers tab offers the same option. Bans set before the
  event log say there is nothing to restore.
- **Shorter notes on allowed, ignored and server-IP rows** in *Needs review*.
  Each row now has one line for the source ("Ignored by: csf.rignore ·
  …"), one for the last record and one for the drop-off date. What to do
  about it moved to the status badge's tooltip.
- **Fix: the "Marked" column header was cut off** in *Needs review*. The
  column is wider.

## 1.15.25 — 2026-10-25

- **On the range card, click a service's IP count to see its IPs.** The
  count in *Violated services* opens the IPs of that service, with reasons,
  right under the row (an IP opens its IP card). The separate "IPs behind the
  ban" list from 1.15.24 is gone.
- **Repeat bans get their service.** When lfd makes an IP permanent
  (PERMBLOCK), its log line does not say which service was attacked. The
  plugin looked for the earlier temp bans in lfd's log, which may have
  rotated by then, and showed "service unknown". Every run now records the
  service of the temp bans it sees, so the service is known when the IP is
  made permanent later. The range card's service table resolves it the same
  way as its list of single bans: before, the table said "repeat ban" while
  the list named the service.
- **Look up a range.** *Look up an IP* also takes a range (`1.2.3.0/24`) and
  opens the range card; on phones the keyboard has "/".
- **The single-ban count of a block ban matches its IPs.** For bans written
  during the 1.15.12 incident, the count from the `csf.deny` comment ("4
  singles") is replaced by the number of distinct IPs in the record (2).

## 1.15.24 — 2026-10-25

- **What a ban rests on stays visible.** When the plugin replaces single bans
  with a block ban, or removes bans for another reason, the IPs and their
  reasons stay in the event log and on the cards.
  - The range card lists a block ban's IPs one by one, with service and
    reason, not only "4 IPs · Repeat ban". The same goes for a watched
    block's temp block ban.
  - A watched block's card says since when it is watched, how long is left
    and what makes it permanent.
  - Events behind a ban or a watch that is still in place are kept past the
    *History kept for* period.
  - Removing a ban (old block ban expired, *Remove*, or CSF's list limit)
    copies the IPs it rested on into the removal record, so the reason stays
    readable after the ban is gone.
  - A temp ban removed because a permanent ban already covers it keeps its
    reason in the record.
  - Bans and suspicious-network warnings record up to 256 IPs (was 40; the
    mail still lists the first 40).
- **No "no recorded violations" for bans the log never saw.** For a ban or
  watch set before the event log started, the cards say so and give the date
  the log started, instead of "No recorded violations from this range".
- **Fix: the same IP counted twice.** Events written during the 1.15.12
  incident list some IPs twice (a block shown as "4 IPs" had 2). The panel
  counts each IP once.

## 1.15.23 — 2026-10-25

- **Record keeping is set in days, not lines** (*Settings → Server → Record
  keeping*). History (bans, warnings, manual actions, setting changes) is kept
  for 180 days and run records for 31 days. Before, they were kept by count
  (5,000 events, 1,000 runs), so how far back they reached depended on the run
  frequency. At a 15-minute run the 1,000 runs covered about 10 days: the
  summary cards' comparison with 30 days ago and the weekly summary's run
  count came up short. Run records are kept for at least 31 days. The card
  shows how many records there are now and how far back they go. The file is
  rewritten at most once a day, not on every run.
- **Log fallback in days too.** Where logrotate is missing, log lines older
  than 30 days are removed (*Settings → Server → Log file*), instead of keeping
  the last 5,000 lines. `LOG_MAX_LINES` is replaced by `LOG_KEEP_DAYS`.
- **The run frequency setting explains the trade-off.** More frequent runs ban
  a block that crosses a threshold sooner (at most one run later). Every run,
  even a quiet one, adds a summary line to the log and a run record to
  History.

## 1.15.22 — 2026-10-24

- **Fix: review rows dropped off a day later than they said.** A row says it
  will drop off on its last record's date plus *Time on the list*. For
  allowed, ignored and server-IP rows (read from lfd's log) and for older
  suspicious-network and skipped rows (from the counter), the plugin kept the
  whole first day of the window, so the row stayed until the next midnight.
  Now it drops off at the time it shows.

## 1.15.21 — 2026-10-24

- **The range card tells the same story as the review list.** Its *Review*
  section used to say only "Flagged as … The top of this card says what to
  do." It now shows what the list row shows: how many IPs and on which
  services, how many blocks, permanent and temp, the narrower range
  suggestion, the repeat badge and the date it drops off the list. It also
  offers the row's ban buttons for the narrower block or range, and
  *Ignore*. Both use the same code, so they always agree.
- **The range card lists temp bans too.** The list of single bans inside a
  range left temp bans out, although the card counted them ("1 temp ban"). They
  are now listed, with the time left. IPs that are on the review row but not
  banned any more are listed under the review section; an IP shows up in only
  one of the two lists.
- **Fix: buttons inside the IP and range cards did nothing.** *Ignore* /
  *Stop ignoring* on the IP card (and now the range card's buttons) did not
  react to clicks, because the cards sit outside the area the click handler
  watched.
- **IPs in the cards' tables look clickable.** They open the IP card, but they
  looked like plain text and broke across two lines. They are now link-coloured
  like the review list's IPs, underline on hover, and stay on one line.

## 1.15.20 — 2026-10-23

- **Fix: two allow lines count as a pair only when they match the way CSF
  does.** A line that opens a port for incoming traffic (`tcp|in|d=22|s=IP`)
  needs an outgoing line with the same port as the *source* port
  (`tcp|out|s=22|d=IP`) to work while the address is banned. An outgoing line
  with the same port as the destination (`tcp|out|d=22|d=IP`) is not a pair,
  and with it the connection is still cut. The IP card used to say "opens only
  that port" for such a line too. Allow entries now show the port field as
  CSF writes it (`tcp in d=22`).
- **Columns line up.** The two columns under the summary cards now share the
  cards' columns: on *Providers* the left column takes two of the three cards'
  width and the right column one, and on the *Overview* the last summary card
  is as wide as the right column.
- **Fix: badges in the review list's status column were cut off.** The column
  is wider, and a badge that still does not fit (some English labels) wraps to
  a second line instead of being clipped.
- **Narrow layout fixes.** In a provider row on the *Providers* tab, the AS
  number no longer runs over the text next to it in a narrow card: the name
  moves to its own line. A card title's count stays next to the title. On a
  phone, the time in a *History* row comes right after the text instead of
  ending up alone on its own line.
- **Update banner:** when the version number has not changed (a change to
  tests or docs only), the banner shows the commit next to it
  (`v1.15.19 (318cba4) → v1.15.19 (13f33f2)`) instead of the same number twice.

## 1.15.19 — 2026-10-23

- **Fix: one-direction allow lines no longer count as "Ban not working".**
  A ban blocks incoming traffic, and outgoing traffic too unless
  `LF_BLOCKINONLY = "1"`. CSF accepts replies on established connections only
  after its ban check. So a CSF advanced allow line that opens one direction
  only (`tcp|in|d=…|s=IP`, or a `tcp|out|…` line on its own) lets nothing
  through while the address is banned: the replies are dropped. Before,
  `tcp|in|d=1:65535|s=IP` (and an advanced line without a port) counted as a
  full allow, so the address's bans were marked *Ban not working* and left out
  of the counts. Now it counts as a full allow only together with the line for
  the other direction (`tcp|out|s=1:65535|d=IP`), or against a ban that blocks
  incoming traffic only: a temp ban written `in` (lfd does this with
  `LF_SELECT` on), or a permanent ban with `LF_BLOCKINONLY = "1"`.
- **Advanced allow lines are read in CSF's field order.** The first `s=` / `d=`
  field after the direction is the port and the next one is the address. CSF
  rejects a line whose first field is an address (`tcp|in|s=IP`), so the
  plugin does not count it as an allow any more. That includes the
  rented-server list and the ban guard, which used to pass such an address on
  every port.
- **The IP card says what a single-direction allow line does under the current
  ban.** With an incoming-only line, if the ban blocks both directions, the
  card says the line opens nothing. With an outgoing line (such as the ones
  Imunify360 adds for its own servers), it says a ban on that address cuts the
  server's connections to it too. "Opens only that port" is shown only when
  that is true.

## 1.15.18 — 2026-10-23

- **Faster suspicious-network check in a run.** The number of different /24s
  in a /16 is now counted only for networks that reach the /16 threshold, and
  without starting extra programs. Before, it was counted for every /16 with
  a single in it (four programs each), which took most of a second per run
  when many networks had singles. The result is the same.

## 1.15.17 — 2026-10-23

- `AG_PROF` also times a run's suspicious-network section step by step, with
  how many /16 networks it looked at and how many reached the threshold.
  Without `AG_PROF` nothing changes.

## 1.15.16 — 2026-10-23

- `AG_PROF` also times the start of a run's block grouping (provider bans,
  repeat-ban services, and each step before the provider check). Without
  `AG_PROF` nothing changes.

## 1.15.15 — 2026-10-23

- **A run no longer starts `csf -t`.** The temp list is read from CSF's own
  file (`csf.tempban`) in the same form `csf -t` prints (one line per port of
  a multi-port ban, expired entries left out). `csf -t` took about a second
  per run on a busy server; reading the file takes a few milliseconds. Both
  gave the same list for single, port, multi-port, outgoing, two-way, range
  and IPv6 temp bans on CSF 16.33. `csf -t` is still used if the file can't be
  read.
- **Fix:** `AG_PROF` printed an error instead of part of its summary when a
  label contained an apostrophe.

## 1.15.14 — 2026-10-23

- **Faster status and runs, third round** (from timings taken inside each part
  on a real server; output unchanged):
  - advanced allow lines (`tcp|in|d=22|s=…`) are read in the same one pass as
    plain address lines instead of one at a time;
  - the rented-server lists are sorted once and kept until they change, and
    lookups in them use a binary search; the review list no longer looks up
    the same addresses in them twice;
  - the *Watched* blocks and the Imunify360 ranking are built in one pass.
- **Fix — HTTP 500 on the first page load after an update.** While cPanel's
  service reloads its configuration, WHM's page header cache can be missing for
  a few seconds and cPanel's own header code throws ("User does not exist in
  cache_keys"). The page now waits briefly and tries the header once more;
  if it still fails, the plugin opens without the WHM frame instead of an error
  page (the frame is back on the next load).

## 1.15.13 — 2026-10-23

- **Fix — a diagnostic status run could turn into a real run.** In 1.15.12,
  `AG_PROF=1 … --status` read `/proc/uptime` with the status output's field
  separator and hit a shell arithmetic error. Bash then left the whole mode
  switch instead of only the function, skipped its `exit`, and went on with a
  normal run. That run read `csf.deny` a second time on top of the first, so
  every single ban counted twice and blocks with two banned addresses reached
  a threshold of three. Normal runs and the panel were not affected (the
  timing code only runs with `AG_PROF`). Now:
  - the timer reads `/proc/uptime` independently of the field separator and
    skips a value it cannot read instead of failing;
  - a mode that stops on an unexpected error exits instead of falling through
    to a run;
  - reading `csf.deny` a second time in one process starts over instead of
    adding to the first read, so an address is never counted twice.
  If you ran `AG_PROF=1 … --status --json` on 1.15.12 and got a block-ban
  email listing each address twice, those bans came from this; remove them
  (with *restore the removed entries*) from *Active range bans*.

## 1.15.12 — 2026-10-23

- **Finer timing for diagnosis.** With `AG_PROF=1` the status and a run
  (also `csf-autogroup dry-run`) now print where the time goes inside each
  part: each allow file read and loaded separately, the review list step by
  step, the provider rankings, the owner cache, and each section of a run,
  with counts (lines, rows, entries). Without `AG_PROF` nothing changes.
  Timing inside loops no longer starts a process per mark: it uses bash's
  `EPOCHREALTIME` where available, otherwise `/proc/uptime`.
- **A run reads CSF's temp list once.** `csf -t` (about a second on a busy
  server) ran twice per run; the second read reuses the first.
- The *Active range bans* rows are built without a subshell per row.

## 1.15.11 — 2026-10-23

- **Faster status, second round** (from a real server's `AG_PROF` profile):
  the *Ban not working* rows matched every ban in the lfd log against every
  allow-list range one by one, now ranges are grouped by network; Imunify360's
  allow list (search-engine bots) is read in one pass; the review list
  filters the event log before reversing it instead of reversing all of it;
  and the threshold preview's per-block loop runs in one pass. Output is
  unchanged.

## 1.15.10 — 2026-10-23

- **Faster status with large allow lists.** With allowed services on, the
  allow list has thousands of ranges. 1.15.7's check for bans on allowed
  addresses compared every ban with every range one by one and judged each
  entry separately, which made every page refresh several seconds slower.
  Ranges are now grouped by network, the allow list's plain address lines
  are read in one pass, and the status is faster than before 1.15.7.
- **Faster status overall.** `csf.deny`, the allow lists and the owner cache
  are each read in one pass instead of line by line; the ignore list is read
  once per request instead of once per block checked; the review list looks
  only at the event kinds it shows; the open-service check builds the list of
  single bans once instead of once per partial ban; and the rented-server
  figures in the Providers tab are recalculated only when their inputs
  change. On a test set of 3,000 single bans, 4,300 allowed-service ranges,
  3,000 owner entries and a week of events the status went from about 11 s
  to about 4 s. `AG_PROF=1` now breaks down the slowest parts further.

## 1.15.9 — 2026-10-23

- **Fix — old numbers after coming back to the tab.** Browsers put a hidden
  tab to sleep, so on return the page still held data from when it was left.
  *Last run* then showed that data's age ("1 hour ago") until the new status
  arrived and said "14 min ago". When the data is more than a minute old,
  *Last run*, *Run time* and *Next* now show "updating…" until the new status
  arrives, and actions wait for it.

## 1.15.8 — 2026-10-22

- **Short command: `csf-autogroup`.** The installer adds
  `/usr/sbin/csf-autogroup` with `update`, `check` (only says whether an
  update is available), `reinstall`, `run`, `dry-run`, `status`,
  `lookup IP`, `log` and `version`; `sudo csf-autogroup update` replaces
  `cd csf-autogroup; sudo bash update.sh`. Existing installs get it with this
  update (the panel's **Update** button or `bash update.sh` one last time).
  `update.sh --check` is new too.
- **Fix — IP card picked the wrong allow line.** With both a single-port and
  an all-ports allow line for the same address, the card showed the first one
  and said a ban on the address works; it now prefers the all-ports line
  (the ban does not work).
- **Fix:** the mail accounts on a *Server's IP* review row now use the same
  window as the IP card (each line's own date), so both show the same
  accounts and counts.
- **A ban that does not work always gets its row.** *Ban not working* rows
  came only from the lfd log, so an address allowed after it was banned, or
  whose lfd log line had rotated away, was shown correctly only on its IP
  card. Bans in CSF on fully allowed addresses now get the row too (once per
  address; the count comes from lfd when it has a line). A ban line without a
  date opens no row.
- **Faster panel on busy servers.** The attempts cache is no longer read
  whole on every refresh, only the lines of the addresses on screen (a server
  hit by SSH brute force can have tens of thousands of addresses in it). The
  cache is rebuilt by the run; the panel and the IP card rebuild it in the
  background only when it is missing or more than two hours old, so a page
  never waits for a log scan. Only one rebuild runs at a time.

## 1.15.7 — 2026-10-22

- **Fix — an allowed address's ban was counted.** lfd writes temp bans for
  addresses in `csf.allow` too (`csf -td` does not check allows), and a
  permanent ban can stay after an address is allowed. These bans do not work,
  but they counted toward the suspicious-network and block thresholds (four
  real bans plus one allowed address raised a network warning), the
  threshold preview in Settings and the IP card's distance to the threshold.
  A ban on an address allowed on all ports is no longer counted anywhere; the
  address keeps its own *Ban not working* row. A range that is allowed as a
  whole (an allowed service) therefore no longer shows as a whitelist-skipped
  block.

## 1.15.6 — 2026-10-20

- **What an address tried, for every service.** Next to the mail accounts,
  the IP lists, the IP card (*Attempts*, also `--lookup`) and email / Slack
  lines now show the SSH users, FTP accounts, cPanel / WHM / Webmail logins
  (an API-token attempt is marked separately from a wrong password) and web
  password users an address tried, and the sites and addresses ModSecurity
  blocked for it. A web ban whose reason names a ModSecurity rule shows only
  that rule's targets. Only lines lfd itself counts are read (its own
  patterns; ModSecurity *Warning* lines such as 404 tracking are not), from
  `SSHD_LOG`, `FTPD_LOG`, `CPANEL_LOG`, `HTACCESS_LOG`, `MODSEC_LOG` and the
  mail logs, with rotated copies including cPanel's log archive.
- **Only the review window counts.** Each line's own date decides, so a log
  that is rarely rotated (cPanel rotates its logs by size) no longer brings
  back attempts from years ago.
- **Counts match lfd.** A dovecot failure line counts as one attempt, as lfd
  counts it, so the numbers add up to the count in the ban reason.
- **Fix:** on a narrow screen the *repeating* tag of a suspicious network hid
  the network address in *Needs review*; the tag now starts the row's note
  line, so the first line of every row stays aligned.

## 1.15.5 — 2026-10-20

- **Mail accounts tried, for every address.** The accounts an address tried
  to log in to with a wrong password (SMTP, IMAP, POP3; from `SMTPAUTH_LOG`,
  `POP3D_LOG`, `IMAPD_LOG` and their rotated copies in the review window) were
  shown only for the server's own IP. They now show for any address: in the
  IP lists of review rows, ban groups and History, on the IP card (also
  `--lookup` in the terminal), and in email and Slack lines next to the ban
  reason. The logs are read in one pass for all addresses and the result is
  kept for 10 minutes.
- **Why lfd made an address permanent.** An lfd repeat ban showed only
  `(PERMBLOCK)`: the rest of lfd's line was cut off with the address. It now
  reads e.g. "Repeat ban (PERMBLOCK): in the last 24 hours, at least 4 temp
  bans, made permanent" (from `LF_PERMBLOCK_COUNT` and
  `LF_PERMBLOCK_INTERVAL`), with the service of the earlier temp ban when
  lfd's log still has it. Records from before this version explain what
  PERMBLOCK means.

## 1.15.4 — 2026-10-17

- **Fix — an ignored address was still reported.** *Needs review* hid an
  ignored allowed / ignored / server-IP row, but the run still wrote its daily
  History record and sent it by email (and Slack). The same held for a block
  skipped because of an allow entry when that block was ignored. Now nothing
  is recorded or sent for what you ignored — also for an address inside an
  ignored range, the same rule as the panel. The IP card finds the ignore
  that covers the address whatever its size (before: only the address, its
  /24 and its /16).
- **Allow entries carry their comment everywhere.** The comment you wrote on
  an allow line (`1.2.3.4 # office`) showed on the review rows and the IP card,
  but not in the email, the History record, the skipped-block email, the ban
  window and the suspicious-network row. All of them now show the entry the
  same way: `csf.allow: 1.2.3.4 (office)`.
- **Email and Slack say what the panel row says.** An allowed-IP violation is
  listed with its hostname and owner, the service (by the panel's name, e.g.
  *Mail sync* instead of `sync`), how many times, the state, the allow or
  ignore entry with its comment, lfd's last record with its time and, for the
  server's own IP, the mail accounts that were tried. An open service names
  the range, the closed services, the violations per open service and the
  owner.
- **Who ignored, and when.** *Ignored* and the IP card show "root ignored it,
  2 days ago" (full date in the tooltip). Entries made before this version get
  the time from the History record of the ignore. Changing the duration keeps
  the original time.
- **New event kind: allowed-IP violations and open services.** These daily
  review records were part of *Run notices* and could not be turned off on
  their own. They have their own row in *Events and channels*
  (`IE_REVIEW`, `IC_REVIEW`; on by default, as before).
- Slack: collected notices are sent whenever any kind in the queue is turned
  on for Slack (before, only when *Run notices* was on).
- **When a review row drops out.** Every *Needs review* row now says when it
  leaves the list by itself if nothing new comes: "Drops off the list by
  itself on Oct 23 if no new attempt comes" — counted from the last attempt
  (allowed / ignored / server-IP rows), the last warning (suspicious
  networks, skips) or the last violation of the open services (open
  services). The IP card says the same, and the glossary explains it. So you
  can wait and watch instead of ignoring a row.
- **Open services follow the same window.** An open-service row counted every
  single ban placed after the partial ban, however old; singles stay in
  `csf.deny` for long, so the row could stay for good. It now counts only
  those from the last *Days kept in the list* days and drops out when the open
  services see no new violation for that long; the daily notice uses the same
  window. *Active range bans* and the unban window still show every violation
  since the partial ban.
- The help of *Days kept in the list* named only suspicious networks
  and skipped blocks; it now says it applies to every *Needs review* row and
  counts from the row's last record.

## 1.15.3 — 2026-10-16

- **Fix — "Your session has expired" on a page left open for long.** Each
  panel request carries a security token that is valid for 12 hours. After
  that the panel said the session had expired and stopped refreshing, so the
  run card and everything else stayed old, even though the WHM session was
  still open. Now an expired but genuine token is replaced automatically and
  the request is repeated once; the notice remains only when the WHM session
  itself has ended (WHM answers with its login page).

- **New-since-last-visit dot on review rows with a new record.** Since 1.15.2
  the *Flagged* time of an allowed, ignored or own-IP row is its first record,
  so a row that got a new record today (counted in the "since your last
  visit" bar, and the row **Show** jumps to) had no "new" mark once the brief
  highlight faded. The dot now also appears when a new record arrived for the
  row's address or range since your last visit; its tooltip gives the time and
  says that *Flagged* shows the first record.

## 1.15.2 — 2026-10-15

- **Allowed, ignored and own-IP rows: first and last record.** In *Needs
  review* the *Flagged* column of these rows now shows the first record in
  the review window (it showed the last one, while the "Last entry" note had
  no time at all); the note reads "Last entry: … (1 day ago)". The IP card
  shows the same in short lines: last entry with its time and the count,
  then the mail accounts for the server's own IP, or the allow / ignore
  source for the others; the "cannot be banned" sentence is no longer
  repeated under the card's firewall result.

## 1.15.1 — 2026-10-15

- **Run card keeps up:** the page asks for a fresh status 3 seconds after
  the cron minute and every 5 seconds until the run's record arrives (it
  waited for the regular 60-second poll before); a tab shown again after
  being hidden, or a page restored from the browser's back/forward cache,
  refreshes right away when its data is older than 30 seconds, with an
  "updating…" note under *Last run* meanwhile. The *Last run* tip shows when
  the status data was fetched, so a stale number can be told apart from a
  stale page.

## 1.15.0 — 2026-10-14

- **Notifications: one table for events and channels.** Settings →
  Notifications now starts with an *Events and channels* table: four kinds
  of event (firewall problem, list filling up, run notices, weekly summary)
  × email and Slack, each cell on or off. Email gets the same per-event
  choice Slack already had (`IE_FIREWALL`, `IE_LISTFULL`, `IE_RUN`,
  `IE_DIGEST` in `config.env`). The old `NOTIFY` and `DIGEST` keys keep
  working and are shown through the table (`NOTIFY=email` reads as the Slack
  column off, `DIGEST=0` as the summary row off); touching the table writes
  the per-event keys. The email and Slack cards are shown only while at
  least one event goes to that channel; the weekly summary card keeps the
  day.
- **Review records in the mail and the summary:** the run mail has sections
  for the day's new review records — violations from allowed, ignored or the
  server's own IPs (service, count, why the ban did not apply, where the
  allowance comes from) and open services behind a partial ban; the weekly
  summary counts both for the week.
- **Fix:** the "since your last visit" bar counted the daily review records
  (and block bans removed outside the plugin) as suspicious networks; each
  kind is named on its own now.
- **Fix:** Settings opened on the Notifications section; it opens on the
  first section (General) now.
- Tests: the state table checks that a run with run notices off by email
  sends no mail and that the list-filling warning still goes on its own;
  the browser test covers the table (eight cells, one click is one unsaved
  change, fits a phone screen).

## 1.14.5 — 2026-10-14

- **History rows line up:** rows without a ⋯ menu (provider-ban changes,
  removed temp bans, grouped rows) drew their time further right than the
  rest, and the expand mark (+) that only rows with an IP list carry pushed
  the date digits of those rows left. Every row now keeps the menu column
  and the mark's slot, empty where there is nothing to show. The browser
  test checks that the time column and the date digits each have one right
  edge.
- **Fix:** the "ignored (until …)" state note on History rows showed the raw
  date (2027-01-03); it uses the panel's date format now.

## 1.14.4 — 2026-10-14

- **Settings sections open the same way:** every section starts with its
  one-line explanation, then the cards. Two sections had the line and four
  did not, so the content jumped while switching sections. The browser test
  checks that the first card sits at the same height in every section.
- **Notifications cards by kind:** Channels (which are on) → Email (address,
  test mail) → Slack (what goes there, test) → Weekly summary. Email and
  Slack are both channels and were split by the summary card; the test-mail
  button sat away from the address.
- **Overview:** the Ignored card moved above Most blocked providers in the
  right column; it is part of the review list, not of the provider summary.

## 1.14.3 — 2026-10-14

- **Settings in order of weight.** The section list opened with
  Notifications while the switch that pauses the plugin and the run interval
  sat further down under Running. The first section is now **General**
  (running / paused, run frequency, language); then Ban rules (which also
  took the review-list period: it is an outcome of the rules), Notifications,
  Sources and refresh, Server (which took the log file: a server matter),
  Settings history. Running and Records are gone as sections.
- **Overview on a phone:** the 30-day chart came before Needs review, so the
  rows that need a decision started a screen down. On a phone the chart now
  comes after the lists; on a wide screen nothing moves.

## 1.14.2 — 2026-10-14

- **History keeps the review list's findings.** Rows for violations from
  allowed, ignored or server-own addresses and for open services (a partial
  ban whose open services keep taking violations) were recomputed from the
  logs on every run and vanished after the review period; nothing was
  recorded. Each run now writes them to History once a day: *Violation from
  allowed IP* (kind, service, count in the last 24 hours, the allow entry,
  lfd's last reason) per address, *Open service* (closed services, count
  since the ban) per range. History has filters for both; the IP card shows
  them. A dry run writes nothing.
- **IP card:** the Needs review line now carries the same data as the table
  row (the mail accounts tried from the server's own address, lfd's last
  reason, the count in the review period); it gave only the short sentence.

## 1.14.1 — 2026-10-14

- **Settings: one card per group.** Each section stacked its groups in a
  single card under small uppercase headings while the Server section used
  separate cards. Every group is its own card now (Block ban, Suspicious
  network, Watching, Old bans; Runs, Needs review, Log file; Owner lookups,
  Rented-server lists, Allowed-service lists, CSF's ASN data, Imunify360;
  Channels and language, Weekly summary, Sent to Slack), with the section's
  one-line explanation above the cards. Labels that repeated their card's
  title were renamed (the log status row, the review-list days field, the
  weekly-summary and Slack fields).

## 1.14.0 — 2026-10-14

- **Wording: "attack / attacker" is now "violation / offending IP"** across
  the panel, the glossary, the mails and the weekly digest, and this README.
  lfd bans an address for repeated failed logins, a ModSecurity match or a
  port scan; a customer who forgot a password or a misconfigured mail client
  trips the same rules, so "attack" overstated what the plugin knows. The
  review list's "allowed attacker" is "violation from allowed IP". The
  glossary explains the term. "Suspicious network" stays.
  The text test refuses the old words in user-facing texts from now on.

## 1.13.20 — 2026-10-14

- **Impact window: examples of refused requests from allowed services.**
  "Responses allowed services got" showed counts only (say, 27 refused with
  403); now it lists the most frequent refused requests under the counts:
  code · site · request ×N, the service and an example IP. A 403 given to
  Googlebot is the site or ModSecurity refusing the page, not a ban; the
  list shows which page. On a phone the example lines wrap instead of being
  cut (the open-address examples too).
- **Ignored card:** one line per row again (range · end date · who · ⋯),
  lined up with the column headings; the two-line row did not match its
  headings and sat on the card's bottom edge. In a narrow column the ⋯ button
  was drawn under the text.
- **Rank numbers only where there is a ranking:** Banned providers listed
  its rows as 1, 2, 3 like Most blocked providers; it is a list, not a
  ranking, so the numbers are gone.
- Browser test: consistency rules on every tab at both widths — a table's
  headings match its row cells, rank numbers appear only in the ranking card,
  no row cell overlaps another, the last row does not touch the card's edge.

## 1.13.19 — 2026-10-14

- **Records merged into Running:** the review period and the log file settings
  were a section of their own next to Running (pause, run frequency); they
  are groups of the Running section now. Settings has six sections.
- **Fix:** the "restart watch" window pointed to "Settings → Records" for the
  watch period, which lives under Ban rules → Watching.

## 1.13.18 — 2026-10-14

Settings, from a desktop screenshot:

- **Number fields** have − / + buttons and are narrow (they were 120 px wide
  text boxes relying on the browser's tiny spin arrows). The buttons step
  within the field's limits and run the same validation as typing.
- **Right column aligned:** the Weekly digest rows (on/off and the day) were
  left-aligned inside the column while every other control sat at the right
  edge; they align right now (left on a phone, like the rest).
- **Old bans moved into Ban rules** as a group of its own: three settings did
  not need a section. Texts that pointed to "Settings → Old bans" now say
  "Settings → Ban rules → Old bans".
- **Fix: windows (Glossary, confirmations) ran past the screen on a phone**,
  hiding the title and the Close button: the height limit was tied to the
  viewport unit, which on phones is the largest viewport with the browser
  bars hidden. The window now fits the visible area; its body scrolls.

## 1.13.17 — 2026-10-14

- **History rows on a phone, tighter:** 1.13.16 moved the time to its own
  line under the details, which made every row five lines. The time (with
  the expand mark) now ends the details text, and the owner joins that text
  instead of taking a line: a typical row is two or three lines. On a wide
  screen the time stays at the right of the first line.

## 1.13.16 — 2026-10-14

Phone layout, from screenshots of the panel inside WHM:

- **Header:** the three buttons (Glossary, Dry run, Run now) stacked on the
  right and made the header twice as tall as the title; they now sit in one
  full-width row under the title (a fourth button, Run log, wraps below).
- **History rows:** the time, the expand mark and the ⋯ menu crowded the
  right of the first line while the badge dropped alone to the next; now the
  first line is the address and its badge with ⋯ at the right, the details
  follow, and the time with the expand mark closes the row. The filter chips
  are smaller so they fit in two rows.
- **Providers → "Ban…":** the page scrolled to the top of the provider-ban
  card, which left the measurement window off screen; it now scrolls to that
  provider's row, with the window right under it, and keeps WHM's sticky
  header clear in whichever container the page scrolls.

## 1.13.15 — 2026-10-13

- **Ignore from the IP card.** The card's Needs review line offers Ignore for
  the row the address belongs to (and Stop ignoring when it is ignored).
- **Change an ignore's duration** from the Ignored card's menu (7/30/90 days
  or indefinitely) without stopping and re-adding it.
- **Restart the watch** of a watched block from its menu and from the IP
  card: the watch period starts again from today (event *Watch restarted*).
- **Fix: the server's-own-IP row listed accounts from today's mail log only.**
  Attempts from a few days ago sit in the rotated `exim_mainlog-YYYYMMDD.gz`
  / `maillog-*`; the plugin now reads the rotated files inside the review
  window too (the row names the base file, not each rotation).
- **Fix: a temporary block ban could be reported as failed although CSF
  placed it.** The check took any "failed" in csf's output as a refusal; a
  Perl locale warning ("Setting locale failed") on the server triggered it.
  The plugin now looks for the ban in CSF's temporary list first and only
  treats csf's own "failed:" / "deny failed:" lines as refusals.
- **Panel polish from the screen review:** the Ignored card's actions sit in
  the row's ⋯ menu (two buttons did not fit the narrow column); the event
  list shows ignore end dates in the panel's date format; on a phone a row
  whose owner is unknown no longer shows a lone "—"; the Settings-only
  wrapping of option rows no longer stacks the chart's 7/30-day switch.
- **Phone layout (390 px), card by card:** the Ignored row fell under the
  general row layout, which left its ⋯ button mid-row; it keeps its own
  two-line layout now. In Watched, the remaining-days bar spans the row when
  the owner is unknown instead of leaving the left half empty. In Most
  blocked providers, the "Ban…" button drops under the text instead of
  squeezing it.
- **Change duration opens its own window:** titled for the change, showing
  the current end date, with a "Change duration" button (it opened the
  "ignore?" window). The IP card's Needs review line no longer repeats the
  address when the row is the address itself.
- **Settings wording:** Ban rules fields are *Permanent ban threshold*, *Temp
  ban threshold* and *Suspicious network threshold* (the group heading
  already says /24 or /16; the label repeated it). The Old bans help named
  the card by its old name "Active block bans".
- Browser test: IP-card ignore, change duration, restart watch, menu
  visibility; status-table cases for restart watch and rotated mail logs.

## 1.13.14 — 2026-10-13

Eight small panel items from the review list of 1.13.11, closed together:

- **Glossary:** entries for ModSecurity, Imunify360, run, dry run, reverse
  DNS / forward check, Team Cymru, AbuseIPDB, *repeating* and the new *range
  ban*; the text test now requires the *repeating* badge to be covered.
- **Range card:** when a wider ban covers the range, "whole range banned"
  was said three times (verdict, layer list, question); now only the verdict
  says it. A service counts as closed by a rented-server list or a provider
  port list only when its UDP side is closed too (web needs UDP 443, HTTP/3).
- **Ban window:** cPanel ports are written as the real list (2077–2080, 2082,
  2083, 2086, 2087, 2095, 2096) instead of "2077–2096", which is not what CSF
  opens; when the range is already inside a wider ban the note says what to
  do (no new ban needed; remove the covering ban to ban it on its own).
- **Most blocked providers:** the bar explains itself (ranking weight, the
  lighter part = ranges added by hand or another tool; on the other tabs the
  count shown) and the provider-ban suggestion says when it appears (5+
  block bans, not already banned).
- **Measure impact:** "web logs not found" names the directories looked at
  and the `DOMLOGS` setting for another location; a long measurement can be
  cancelled (the wait closes, a late answer is ignored).
- **"Active block bans" is now "Active range bans"** on the KPI and the card:
  it counts /16 network bans, announced-range and partial bans as well, which
  the old name hid. Glossary entry *Range ban*.
- **Settings:** the dots in the section menu have tooltips (unsaved change /
  newer version / missing tool / field error) and the Save bar names the
  section that holds an error, since Save is disabled until it is fixed.
- **Dry run:** the window opens with a summary — what the run would do (ban,
  unban), notifications that would go out, problems, the per-round lines —
  and the raw engine output under "Raw output".

Also in this version:

- **Ignore indefinitely.** The Ignore window offers "Indefinitely" next to 7,
  30 and 90 days; such an entry stays until you stop it (the Ignored card
  shows "no end date"; the IP card and the event say "indefinitely").
- **Fix: "Stop ignoring" was invisible.** The Ignored card sits in the narrow
  column of the Overview, and its four-column row pushed the button past the
  card's edge, where it was clipped. The row is now two lines (range · Stop
  ignoring / end date · who), and the browser test checks that the button is
  inside the card. The IP card of an ignored address also offers Stop
  ignoring.
- Mails and the weekly summary use the new "Active range bans" name too.

## 1.13.13 — 2026-10-13

- **Fix: the IP card failed with "abKind is not defined"** for an address in
  the review list (1.13.12: the helper that names the review state was
  defined inside the review list's code, out of the IP card's reach). The
  card and the Needs review rows now share one top-level helper.
- **Fix: Ignore was missing for some review rows.** The rows for allowed or
  ignored attackers, allowed ranges and open services had only "IP card" in
  their menu, although the card's text says every row can be ignored. They
  now have Ignore like the other rows, and the engine accepts a single IP or
  any /8–/31 range as the ignore target (it took only /16 and /24).
- **IP card for the server's own address** says so in the verdict ("lfd
  always ignores its own addresses; the plugin never bans a range that
  contains its own IP") and shows no ban buttons; it used to read like an
  allow-list entry with ban buttons that the engine would refuse.
- **The *Server's IP* badge fits the state column** (it was cut off as
  "Sunucunun ker…"); the glossary entry is "Server's IP (its own address)".
- **Fix: option rows in Settings ran past the card on a phone** (390 px, e.g.
  Notification channels); they wrap now.
- **New: browser test of the panel** (`tests/arayuz/`): the real pages in
  PHP's built-in server driven by a headless Chromium — every tab at desktop
  and phone width (no overflow, no clipped badge), the glossary, the IP card
  and menu of every review row, and the Ignore / Stop ignoring flow end to
  end, so a scoping slip like the IP card error above is caught before a
  release. The real-CSF container setup now gives lfd a temporary SSH ban
  (`LF_SSHD_PERM = "3600"`: a value of 0 is not "temporary" in CSF) and, where
  the container's DNS answers no Team Cymru query, a `dig` wrapper that
  answers for the test network.

## 1.13.12 — 2026-10-13

- **Needs review: the server's own IP.** lfd never bans the server's own
  addresses (its `ignoreip` check; measured on CSF 16.33), so failed logins
  coming from the server itself were listed as *Ignored* with an unknown source
  and a ban hint. They now have their own state, *Server's IP*: no ban
  button, and when the mail logs (`SMTPAUTH_LOG`, `POP3D_LOG`, `IMAPD_LOG`;
  exim and dovecot formats) show which accounts tried wrong passwords from
  inside the server, the row lists them with attempt counts, so the site or
  script behind them can be found.
- **Needs review: no more "unknown" ignore source.** For an ignored address
  that is in none of the allow or ignore files, the plugin now looks where lfd
  looks, in lfd's order: `CC_IGNORE` (country or ASN, from the owner cache),
  `RELAYHOSTS`, and `csf.rignore` through lfd's own reverse-DNS cache
  (`csf.dnscache`) or one lookup. The row names the source; when nothing
  matches it says which lists were checked.
- **Needs review: your `csf.allow` comments.** The comment on an allow line
  (`1.2.3.4 # office`) is shown next to the source in the review list, the IP
  list and the IP card, so you can tell why an address is allowed.
- **Fix: a successful SSH login is not an attack.** lfd's `*SSH login*` alert
  for an allowed address ends in "- ignored" too; it was counted as an ignored
  attacker.
- **Fix: an allow line that opens every port** (`tcp|in|d=1:65535`) counts as
  a full allow (*Ban not working*), not as a single-port one.
- **Banned providers have their own card.** The *Banned* tab of *Most blocked
  providers* was a state list among rankings and did not fit on one line; it is
  now the *Banned providers* card below it, on the Overview and the Providers
  tab.
- **Real-CSF tests in a disposable container.** `tests/senaryo/kur-bulut.sh`
  installs cPanel's CSF (from GitHub or a given `cpanel-csf` RPM / archive) with
  the cPanel-only Perl modules stubbed, starts lfd and lets it extract the
  provider and country zone files the scenarios need (lfd only does that on
  start, for what `CC_DENY` names), so `GERCEK=1 bash tests/senaryo/calistir.sh`
  runs there. The scenario test restarts lfd without systemd, keeps the
  session's proxy out of the test client and binds its test web servers to
  IPv4 (a network namespace without IPv6 refused the default dual-stack
  bind). Measured on the way: with `LF_SSHD_PERM = "1"` lfd asks `csf -d` for
  the ban and CSF refuses an address that is in `csf.allow` ("deny failed: …
  is in the allow file"), so no ban is placed at all; the test VM uses
  temporary bans. New status-table cases for every item above.

## 1.13.11 — 2026-10-13

- **New: sites behind a CDN.** When a site's domain or its www name points to
  a CDN (QUIC.cloud, Cloudflare, Sucuri, CloudFront, Fastly, Akamai) or another
  address instead of this server, its visitors reach the firewall through the
  CDN and a CSF ban can not cut them. `tools/cdn-sites.sh` finds these sites
  once a day by DNS (and the CDN by its response headers). Measure impact shows
  their requests in their own bucket ("a ban does not affect them", with where
  to block them: the CDN's panel), and `tools/ban-leak.sh` no longer counts them
  as leaks but lists them separately. Measured with real DNS and HTTP replies.
- Measure impact: the "bans on this provider" list used the monospace font of
  the request lists; it reads as normal text.
- **Glossary covers every state the panel shows,** in sections (bans,
  providers and lists, allows and ignores, review list, tools): the new review
  states, the allow list vs ignore difference and CSF's `IGNORE_ALLOW`
  setting, announced range, full/partial, came back, manual, old, provider
  (ASN), CSF and lfd. The badges' tooltips say the same and name the CSF
  setting behind them. The text test now fails if a state badge has no
  glossary entry.
- **New: allowed but attacking.** lfd can not stop an address that is allowed
  or ignored. Measured with real lfd (CSF 16.33):
  - With `IGNORE_ALLOW = "0"` (CSF's default) lfd still bans an address that is
    in `csf.allow` (also a range), but the ban does not work and the alert says
    "block may not work".
  - With `IGNORE_ALLOW = "1"`, and for `csf.ignore` / `csf.rignore`, lfd does not
    ban and writes "… - ignored" for every attempt.

  The review list now reads these lines from the lfd logs of the last 7 days,
  rotated and compressed ones included, so a temp ban that already expired is
  still seen. Each attacker shows once, in the widest group that applies:
  - several addresses inside one allow entry: one "Allowed range" row;
  - a block where allowed and banned attackers together reach the block
    threshold: the usual "Skipped" row;
  - a network that meets the suspicious-range rule: the usual "Suspicious" row;
  - otherwise one row per address: "Ban not working" (full allow) or "Ignored"
    (`csf.ignore`/`csf.rignore`: CSF also refuses to ban the address on its
    own, but a ban on the block containing it cuts it — measured).

  A row from an allowed service offers "Exclude from allowed services"; for
  your own `csf.allow` / `csf.ignore` entries it says which file to edit. The IP
  card and the range card show the same information.
- **New: open service.** When attacks on the services a partial ban
  leaves open reach the block (or network) threshold after the ban went in,
  the range shows in the review list as "Open service" with "Change ban".
- The review list and the IP card name an allow entry the same short way
  ("allowed service openai-gptbot (…)"); the full path is in the tooltip.
- `tools/ban-leak.sh` counts rented-server list requests only from the moment
  the rule is in place (written by `tools/cloud-ban.sh`); requests from before
  are the old state, not a leak.
- The service of lfd's "ignored" lines (they carry no "(sshd)" prefix) is
  recognised (SSH, POP3/IMAP, SMTP AUTH, FTP).
- **Fix — false "Runs are not on schedule" for a few seconds.** Returning to a
  panel tab left open in the background redrew it with the old data first, and
  the last run time compared to the current clock looked hours late until the
  refresh arrived. The overdue check now waits for fresh data.
- **Faster status:** `csf.conf` is read once per call instead of on every
  lookup, the SSH port (`sshd -T`) is looked up once, and rented-server list
  membership is checked for all addresses in one pass instead of re-reading
  every list per address.
- **IP card says each thing once.** For an allowed address the allow list was
  repeated four times (result, under the ban buttons, block state, whitelist)
  and the card did not fit the screen. The result names the list briefly
  ("allowed service openai-gptbot (…)"), the full path stays under Whitelist,
  the block state is one sentence. A "not blocked" badge no longer repeats the
  "not banned" result.
- **Range card knows the range's own ban:** kind, date, kept, how many singles
  it was put on and the attacks behind it (from the event log), so a banned
  block no longer reads "no bans in this range"; its old watch record is not
  listed as a watched block.
- **Tests:** the state table covers the allowed-but-attacking cases (ban not
  working, ignored with `IGNORE_ALLOW`, `csf.ignore`, not allowed, single-port
  allow, allow-range group, mixed block, older than 7 days, rotated `.gz` log,
  open service); the real-CSF scenarios send failed SSH logins from an allowed
  client to real lfd with `IGNORE_ALLOW` 0 and 1 and with `csf.ignore`; the
  speed test includes 20 old warnings and 200 allowed-attacker lines.
- **Tests:** real-CSF scenario for "exclude from allowed services": an allowed,
  banned IP gets through; after the exclusion is saved and applied its ban
  works, the rest of the list stays allowed, and removing the exclusion
  restores it.
- **Fix — automatic block ban no longer erases lfd's repeat history.** The
  singles inside a new /24 were removed with `csf -dr`, which also deletes the
  address from lfd's temp-ban history (`csf.tempip`, measured): an attacker that
  came back was counted as new by lfd. They are now removed from `csf.deny`
  directly; the /24 already covers them.
- **Fix — a full range ban no longer ends watching for good.** Banning a range
  removed the watch records of the blocks inside it and lifting the ban did not
  bring them back, so a block that attacked again was not seen as "came back".
  The records are kept with the ban's restore copy and return when the ban is
  lifted (or removed from the CSF screen) while the watch period is still
  running. With "keep covered entries" watching is not interrupted.
- **New: block bans dropped by CSF's list limit are noticed.** When the
  permanent list reaches `DENY_IP_LIMIT`, CSF deletes the oldest lines not
  marked "do not delete" on every new ban — the plugin's block bans included,
  while the singles inside them are already gone (read from CSF's source,
  tested with real CSF). Each run now compares the plugin's block bans with the
  previous run: a block that left `csf.deny` without the plugin (and is not
  covered by a wider ban) is watched and reported by email and in History
  ("Removed by CSF limit, watched"), with the advice to raise `DENY_IP_LIMIT`.
  A watched block that reaches the threshold again — through temp bans or
  permanent singles — gets a permanent ban marked "do not delete".
- **Fix — provider ban was not seen when deciding a /24.** The run checked a
  block's singles against the provider ban before it had read the provider ban
  list, and before it knew the new attackers' owners; a block whose attacks the
  provider ban already closes was banned anyway and then listed as "no longer
  needed". Measured with real CSF.
- **Fix — rented-server list and ban guard used their own idea of "allowed".**
  Both run before CSF's allow list, so they exempt what CSF lets in. A
  single-port allow line (e.g. SSH only for a customer, or the plugin's own
  exception lines) exempted the address on every port, and `GLOBAL_ALLOW`,
  DynDNS and temp allows (`csf -ta`) were not exempted at all. One shared list
  (`tools/allow-list.sh`, used by both and by the leak check) now follows CSF:
  a full allow passes everywhere, a single-port allow only on its port. Tested
  per line type and with packets on real CSF.
- **Fix — `csfpost.sh` location.** CSF runs `/usr/local/csf/bin/csfpost.sh` when
  it exists and then ignores `/etc/csf/csfpost.sh` (read from CSF's source).
  The tools now write to the file CSF runs and clean the other one, so the
  rented-server rule, the ban guard and the block counter come back after
  `csf -r` on such servers too.
- **Fix — "still being attacked" counter of banned blocks.** The counting rule
  moved to the very top of mangle PREROUTING: attempts dropped by the
  rented-server list or the ban guard (which drop before CSF) are counted too,
  so a block attacked recently is not removed as old. CSF clears the counters on
  every reload; the plugin now reads them before each of its own reloads.
- The service of a single lfd made permanent (PERMBLOCK) is found the same way
  in the run and on the status screen (all rotated lfd logs, cached).
- The daily tasks are marked done only after they ran: a run cut short does
  them on the next run. The provider-data refresh gives lfd 12 hours to download
  before putting the old file back.
- Lifting a ban keeps the restore copy if the allow file could not be written;
  a temp ban counts as placed only if CSF really lists it.
- `tools/ban-leak.sh` reads every rotated lfd log (any naming, compressed or
  not) for temp bans.
- The status band says "CSF not found" when CSF is missing, instead of "rules
  not loaded".
- **Range card for any range.** Clicking a /26 or a /12 in a table opened the
  IP card of its first address; it now opens the range card for exactly that
  range (bans are offered for /16–/24 only). A /32 opens the IP card.
- **Review list:** the summary under "To review" counts each kind (suspicious /
  skipped / allowed attacker / open service); long lists show 20 rows with
  "show more" (ignored list: 10).
- **Clearer texts:** the save dialog and the settings history name every
  setting and show values in words ("Off → On", "5 min"), list settings as
  added / removed; error notices are sentences instead of codes; texts point
  to the real Settings section names; numbers that depend on a setting (review
  days, block threshold, suspicious-network threshold, warning days for list
  downloads) follow the setting; IPv6 input explains that only IPv4 is
  handled; "Remove" for an ignore reads "Stop ignoring".
- **Safer actions:** "Remove all" for bans no longer needed asks for typed
  confirmation when kept, manual or partial bans are among them and reports
  how many were removed; "Resume" says that CSF and lfd restart; leaving
  unsaved settings asks in the panel's own dialog.
- **Fresh data:** after a ban the reopened IP / range card shows the new ban;
  the "data from … ago" bar counts on during an outage; "Next run" is empty
  while paused; Measure impact shows when it was measured; a failed event log
  read is reported in History.
- **Phone:** the active bans table can be sorted from a "Sort" menu (the column
  headers are hidden on narrow screens); the save bar no longer covers the last
  fields; tapping a badge shows its explanation.
- Settings hide the Imunify refresh when Imunify is not installed and lock the
  schedule when there is no crontab; "Excluded from allowed services" is
  checked before saving.
- **Tests:** a test for the shared allow list (every CSF line type), state
  table rules for the /24 removal, watch records across ban / unban / keep /
  removal in CSF, and the range card; real-CSF scenarios for the provider ban
  in /24 decisions, lfd's history after a /24, single-port and temp allows on
  the rented-server list and the ban guard, the `csfpost.sh` location and the
  block counter in mangle.

## 1.13.10 — 2026-10-12

- **Review rows are re-checked against today's data:** an old warning stays
  only while its range still meets the rule (enough singles across at least
  two blocks) and the attacked services are not already closed by another
  layer; the attacked service of a PERMBLOCK single is read from the lfd log,
  otherwise the row says "service unknown".
- **New: range card.** Clicking a range (/16, /24 or an announced range)
  anywhere in the panel opened the IP card of its first address, which then
  talked about that one IP. It now opens the range itself: is the range
  banned (fully, partially, not), each attacked service closed or open for
  the whole range, what to look at, the bans inside it (single bans with
  reasons), its review entry, owner and the ban button.
- **Tests:** the state table now also checks that review rows are re-checked
  (singles below the rule, singles gone, attacks already closed, still valid)
  and that clicking a range opens the range card.
- Long layer badges in the IP and range cards wrap on narrow screens instead of
  running out of the card.

## 1.13.9 — 2026-10-12

- **Glossary window:** the two columns now run edge to edge with equal margins
  on both sides (the body was indented under the title), and the window is
  wider so the explanations take fewer lines.
- **Allowed-service tiles:** the Google and OpenAI descriptions fit on one line
  again (the sub-list chips below already name each list).
- **Review list is a table** with column headers like Active block bans:
  network · state · why (how many IPs, which services) · owner · flagged
  (relative time, full date on hover) · suggested ban · menu. Longer notes
  (blocks, permanent/temporary, the narrower range to ban, "covered by … but
  SSH is open") sit under the row. Clicking the IP count opens the IPs.
- **Fix — old suspicious-range warnings said nothing.** Warnings recorded before
  the event log (date only) showed no IP count, services or owner, and were not
  checked against provider bans and rented-server lists. They are now rebuilt
  from the single bans in CSF: IP list with reasons, counts, owner; a range
  whose attacks an active list or provider ban already closes drops out; one
  whose singles are gone says so.
- **IP card:** the result line now starts with the glossary terms — "fully
  banned", "partially banned" (what is closed, what stays open) or "not banned".
- **Column headers** also on the IP list under a row, the Ignored card (now a
  table with an explanation), and the Measure impact tables.
- The IP list showed "do not delete" in English in the Turkish panel; it reads
  "silinmez" with an explanation.

## 1.13.8 — 2026-10-12

- **Fix — the Imunify360 protection lost its place.** Imunify360 puts its own
  `INPUT` chain back on top within about a minute, so the 1.13.7 rules in
  `INPUT` (ban protection and rented-server lists) ended up behind it again.
  Both now live in the `mangle` table's `PREROUTING`: it runs before the
  redirect, so the original port is seen, and Imunify360 has no rules there.
  Only new incoming connections are checked; this server's own outgoing
  connections are not touched. Nothing is left in `INPUT` after the update.
- **Allowed-service sub-lists:** Google (4 lists) and OpenAI (GPTBot,
  OAI-SearchBot, ChatGPT-User) show each list as a chip on their tile; each can
  be switched off on its own (`SVC_SKIP`).
- **New: exclusions from allowed services** (`SVC_EXCEPT`): addresses or ranges
  that stay out of the allowed lists even when a list contains them; the
  covering range is split so the rest stays allowed. A ban on an allowed
  address has no effect (CSF applies allows first); the IP card, the review
  list and History offer "Exclude from allowed services" for such an address.
- **IP card redesigned:** the answer first (banned or not, and whether the ban
  actually works), then firewall layers, blocks, allow lists and the owner in
  their own sections. An allowed address no longer says "you can ban it by
  hand" while also saying bans have no effect.
- **Measure impact also shows past bans:** how many of the provider's addresses
  are banned in CSF, how many of those bans work, how many sit in a
  rented-server list and how many are on allowed-service addresses (no
  effect), with the services attacked and the bans one by one. When the last
  24 hours had no traffic but there were bans, the verdict says so.
- **"Service unknown" fills in over time:** the attacked service of a
  permanent repeat ban is read from the first temp ban in `lfd.log` and its
  rotated copies (also `.gz`) and kept in a cache, so it no longer disappears
  when the log rotates.
- **Glossary** is a proper button at the start of the header actions; with a
  window open the page scrolls once (no frame inside a frame).
- **`tools/ban-leak.sh`:** port rules for everyone (`s=0.0.0.0/0`) are no
  longer counted as bans; new section *banned but allowed* lists bans that sit
  inside an allow list, with the list.

## 1.13.7 — 2026-10-10

- **Fix — with Imunify360, port-based bans could be bypassed.** Imunify360
  redirects addresses on its grey / splash-screen / captcha lists to its
  WebShield ports and accepts them before CSF. Bans that look at the port
  (web-only partial bans, `CC_DENY_PORTS` provider and country bans, the
  rented-server lists) then did not match, and a banned address that passed the
  WebShield check could open the sites. A new chain at the
  top of `INPUT` (`tools/ban-guard.sh`) applies those bans to redirected
  connections on the original port, after CSF's allow list. Full bans were not
  affected.
- **Rented-server lists:** the rule moved from the end of CSF's `LOCALINPUT` to
  the top of `INPUT` and matches the original port. Addresses in `csf.allow`
  (and the files it includes) are exempt inside the set, since the rule now runs
  before CSF's allow list. Each run puts the rule back first if another tool's
  chain went in front of it.
- **New: `tools/ban-leak.sh`** (read only) — counts requests in the web logs
  that reached the sites while a ban was in force, layer by layer, and lists the
  rules that rewrite or accept traffic before CSF.
- **Settings regrouped:** Notifications · Ban rules (thresholds and the watch
  period) · Running · Sources and refresh (owner lookups, list refresh, CSF's
  ASN data, Imunify360) · Old bans · Records · Server · Settings history, with
  small headings inside each section. The list refresh settings moved here
  from the Providers cards (the cards link to it); saving them no longer
  restarts CSF and lfd.
- **Clearer screens.** Measure impact opens with the question and its answer
  (what a ban would change), splits requests into allowed services, addresses
  already closed by a rented-server list and the rest, gives a verdict, and
  keeps the raw lists in closed sections. Ranking rows show one fact per line.
  Country, provider (ASN), filter-count and Imunify360 reason badges explain
  themselves on hover; "do not delete" reads "kept" with an explanation; the
  History rows put the owner on its own line; list tiles say "not selected"
  instead of a dash.
- **Measure impact:** requests are split into allowed services, addresses in an
  active rented-server list, and the rest. The request examples now show the
  right site (they sometimes showed the previous log line's site) and each
  address's current state (temp ban and time left, permanent ban, block ban,
  Imunify360 block list).

## 1.13.6 — 2026-10-09

- **The panel opens much faster.** Reading the server's state repeated costly
  work per provider and per single ban: the lfd log was searched once per
  PERMBLOCK address, each banned provider's whole address set was listed just
  to count it, the rented-server share compared every range with every list
  range, and the provider ranking was computed twice. All of these now run in
  one pass. On a test server with 1,500 bans, 450,000 lfd log lines and 6,000
  Imunify360 entries, the state went from about 2 minutes to under 8 seconds;
  the output is the same. Set `AG_PROF=1` when running
  `csf_autogroup.sh --status --json` to see where the time goes.
- **Fix — "already in a rented-server list" share was too high** when list
  ranges overlapped (the same addresses were counted once per list). It is now
  the exact share of the provider's addresses inside the lists.

- **Refresh and timing periods are settings now** (they were fixed in the
  code). Rented-server and allowed-service cards get a *Refresh* section:
  how often the lists are downloaded again (default every day) and after how
  many days of failed downloads it is reported (default 3). The provider-ban
  card: how old CSF's ASN data may get before lfd downloads it again (default
  25 days). Settings → Lookups: how long a block's owner is kept (30 days) and
  how often Imunify360's list is read (60 minutes). Settings → Retention: how
  recent an attempt keeps a block from being "old" (30 days). All are also
  `config.env` keys (`CLOUD_REFRESH_DAYS`, `CLOUD_FAIL_DAYS`,
  `SVC_REFRESH_DAYS`, `SVC_FAIL_DAYS`, `GEO_REFRESH_DAYS`, `OWNER_TTL_DAYS`,
  `IMUNIFY_REFRESH_MIN`, `BLOCK_ACTIVE_DAYS`).
- **Most blocked providers:** each row shows the attacked services with their
  counts (web, mail, SSH…) and when the last attack was.
- **Measure impact** also lists examples of failed requests (403, 404, 5xx…)
  with the site, the request and an example IP — not only the successful ones.
- Waiting screens (opening, actions, Measure impact) no longer count seconds;
  they only say what is being waited for.

## 1.13.5 — 2026-10-09

- **Fix — the server's own provider could be banned.** The protection asked
  Team Cymru (DNS) for the server's provider; on a fresh install with DNS not
  answering it stayed empty. It now falls back to CSF's own ASN data
  (`ip2asn`), and if that is missing too, no new provider is added to the ban
  (those already applied stay) and the reason is shown.
- **Fix — country bans were not taken into account** when deciding whether a
  suspicious network is already closed: a network in a country listed in
  `CC_DENY` (or in `CC_DENY_PORTS` for the attacked ports) no longer stays in
  *Needs review*.
- **Fix — port ranges** (`1000:2000` in CSF's port lists, `30000_35000` in a
  partial ban) are understood when checking whether a service is closed.
- **Automatic block bans count only attacks on open services.** Single bans
  whose service is already closed by a wider layer (provider ban, active
  rented-server list, country ban, or a partial ban covering the block) are
  attacks from before that layer existed; they no longer push a block over the
  threshold. Attacks on a service that is still open (e.g. SSH under a web-only
  list) still do. Same rule as for suspicious networks.
- **Most blocked providers:** a provider banned with the port list only shows
  up again when attacks continue on services that list leaves open, tagged
  "banned on TCP 80,443; attacks on open services". Attacks on the closed ports
  are not counted. Providers banned on everything stay out of the ranking.
- **Bans no longer needed** also lists blocks inside a `/16` (or wider) ban;
  *Remove all* covers them.
- **Old block removal keeps blocks that are still being tried.** A banned
  block's traffic is dropped by the firewall and never reaches lfd, so the
  plugin now counts it itself: an `ag_hits` ipset with a counter per banned
  range and one rule at the top of `LOCALINPUT` that only counts (it neither
  blocks nor allows; tested against a real CSF — bans keep working, the counter
  rises per block). CSF deletes both on every reload; a `csfpost.sh` line
  rebuilds them from `csf.deny`, and each run reads the counters first. A
  block with an attempt in the last 30 days is not "old" and is not removed;
  its last attempt shows in the state tip of Active block bans. Pausing the
  plugin removes the rule and the set.
- **Old block removal keeps "do not delete" blocks** (blocks that came back and
  were made permanent, and blocks marked by hand); the *Old* filter matches.
- The ban window picks the widest ban already covering a range (it depended on
  the order of lines in `csf.deny`).
- The IP card uses the engine's `csf.rignore` matching (regular expression and
  forward check, like lfd) instead of a plain suffix match.
- A rented-server list that fails to download is retried at most once an hour
  for the same settings (a changed source was retried every run, holding the
  lock up to 5 minutes when the server can't reach out).
- A provider banned with the port list and also inside a rented-server list is
  no longer reported as "port missing" for a service the list closes.
- **Settings → Server → CSF list limits** shows how full each list is
  ("9 / 1,000 lines · 1%" with a bar; orange from 80%, red from 90%, as on
  Overview).
- LFD PERMBLOCK: when the IP's earlier temp blocks are no longer in the log,
  the service is taken from the PERMBLOCK line's own trigger tag
  (`[LF_SSHD]`). Checked against a real CSF/lfd, which also confirmed the
  csf.deny and lfd.log formats the engine reads, that the rented-server rule
  survives `csf -r` and a full restart via `csfpost.sh`, that it drops new
  connections from listed addresses while `csf.allow` still lets them in, and
  that a newly added provider's set stays empty until lfd restarts (~12 s)
  while filled sets are never emptied by a reload.
- **Fix — the first run after turning on a rented-server list** didn't count
  it: whether the list is really active was decided before the run applied it,
  so that run could add a block ban the list already made unnecessary. It is
  now decided again right after the list is applied.
- **Fix — a warning mail with no matching row in *Needs review* (or the other
  way round).** With a partial ban on a network, the engine checked whether a
  wider layer closes the attacks using the attacks from *before* the ban too,
  while the warning and *Needs review* use only those after it. Both now use the
  attacks after the ban.
- A watched block whose watch period ran out during a run gets a new temp ban
  instead of being made permanent (expired watch entries were only cleared at
  the end of the run).
- Tests: `tests/senaryo/gercek.sh` runs the scenario matrix against a real
  CSF/lfd (16.33) in a local test VM.
- Tests: `tests/senaryo/calistir.sh` grew to ~50 scenarios (country bans,
  own-provider protection, ranking, old blocks, block thresholds, ban window,
  `csf.rignore`); `tests/senaryo/birim.sh` checks the port-range helper. The
  test stand-ins give the server an IP and provider (`ip`, `dig`).

## 1.13.4 — 2026-10-08

- **Waiting box in the middle of the screen:** while an action runs, a box in
  the centre says what is being done and what it waits for — CSF rebuilding
  its rules after a ban change, CSF plus an LFD restart after provider
  settings, or "CSF is not touched" for ignore / stop watching — with the
  seconds passed. The old line at the top of the page could sit under WHM's
  header.
- **"Empty in CSF" right after a reload:** while LFD has just restarted, the
  provider sets are still being filled; the Providers tab now says
  "CSF is loading…" instead of "empty / not loaded" and checks again every 10
  seconds until they are filled. The status output carries how long LFD has
  been running (`health.lfd_age`).
- **Active block bans:** the "in a provider ban" / "in a rented-server list"
  tag no longer pushes the owner's name out of a narrow column; on tagged rows
  the AS number moves to the tip, the tag is shorter.
- **Fix — allowed services were not treated as whitelisted.** Lines of the
  plugin's own allow file (Googlebot, Bing, payment notifications…) and its
  `Include` line were skipped together with the plugin's port exceptions, so a
  block of an allowed service could get a block ban. Now only the port
  exceptions are skipped; the allowed services count as whitelist, a block
  there is "skipped (whitelist)" and names the service.
- **Fix — rented-server lists counted as closed when they weren't.** With the
  plugin paused, or when the `ag_cloud` set isn't loaded in the firewall, the
  downloaded list files still made networks look closed: warnings were hidden
  and *Bans no longer needed* could suggest removing bans. Coverage now
  requires the list to be really active.
- **Fix — attack type from the wrong part of the note.** The country and
  reverse-DNS part of an lfd note ("…from IP (US/United States/mail.smtp…)")
  and words in a ModSecurity rule message ("cPanel", "spam") could put an
  attack on the wrong service. ModSecurity is always web; the country/rDNS part
  is ignored (engine and panel alike).
- **IP card:** an IP in `csf.ignore` (or GLOBAL_IGNORE) is no longer reported as
  "allowed" — those only stop lfd; firewall bans still apply. A port-only allow
  line is not a full allow either; both get a note under the result.
- The English panel calls the card *Needs review* everywhere (some texts said
  "To review").
- **Fix — LFD PERMBLOCK:** an IP that LFD made permanent after repeated temp
  blocks (LF_PERMBLOCK) was treated as "service unknown", so a suspicious
  network whose attacks were all closed (e.g. web attacks inside a rented-server
  list) stayed in *Needs review*. The real service is now read from the IP's
  last temp block in `/var/log/lfd.log`; if the log no longer has it, the IP is
  left out of the check (it is permanently banned on its own). A network with
  attacks on a service that is still open stays visible and names it.
- **Measure impact:** response codes are shown separately for allowed services
  (Bingbot, DuckDuckBot…) and for everyone else, with the request count per
  allowed service; while it runs it says what it reads and the seconds passed.
- **IP card:** when the IP is in a rented-server list, the tag and the result
  say so ("This IP is in the DigitalOcean rented-server list · blocked: tcp
  80,443"); before, "Rented-server list · DigitalOcean" read like the owner.
- **Most blocked providers:** the tabs wrap instead of cutting *Banned* off in
  a narrow column; *Banned* lost its own count (the header shows the selected
  tab's total, like the others); the Imunify360 note no longer says
  "information only" next to rows that have a *Ban…* button.

## 1.13.3 — 2026-10-07

- **Full lists, short at first:** Most blocked providers, provider ban events
  and Bans no longer needed show the first few rows with the total in the
  header; *More*, *Show all* and *Collapse* sit under the list. The ranking now
  holds every provider (was cut at 10, so "show all" had nothing more).
- **One name per concept:** *Cloud lists* is now **Rented servers** (the
  servers cloud companies rent to anyone), "inside a cloud list" is
  **Bans no longer needed**, *Needs attention* is **Needs review** everywhere
  (panel, mail, log). The Providers tab opens with one sentence on how the three
  layers fit together, rented servers first.
- A provider in the ranking that is partly inside a rented-server list says how
  much of its address space is already closed there, so a provider ban that
  would add little is visible before you add it.
- **Terms** button in the header: a short glossary of the words the panel uses.
- Active block bans says in one line what it lists.
- The browser tab shows the plugin's name ("WHM [server] CSF Auto-Group -
  138.0.13"); WHM's page template left the name out.
- History shows owners with their short name, as the tables do
  ("AS15169 Google LLC, US").
- **Phone:** filters and tabs wrap to a second line instead of hiding off the
  edge; Active block bans rows give the owner a full line (names were cut to one
  letter) and drop the empty "—"; the run band's three values no longer overlap.
- Wider screens: the block column fits "temp ban: 11 h 58 min left"; the layer
  cards' warning ("4 lists can't be downloaded") wraps instead of being cut.
- New checks for development: `tests/ayar-tutarliligi` (every setting value
  the panel can send passes both the panel and the engine) and `tests/metin`
  (no old concept names left).

## 1.13.2 — 2026-10-07

- **Fix:** turning on Microsoft 365 in Allowed services couldn't be saved
  ("bad_value: SVC_SOURCES") — the panel's check didn't allow digits in source
  names. The save dialog lists what was added and removed in lists instead of
  the whole list on one line.
- **Active block bans:** every row is one line again. The state is one badge
  ("partial · Web", "temp · 5 h", full text in its tip); "inside /16",
  "in the provider ban", "in a cloud list" moved next to the owner; owners show
  their short name ("DigitalOcean, LLC").
- **Most blocked providers:** tabs say what they hold — *Attacks*, *Added by
  hand* (was "Other blocks"), *Imunify360* and a new *Banned* tab (the banned
  providers used to be stuck under the list); each tab has a one-line note,
  on Overview too. Every row has a reason (from the single bans' notes when the
  event log has none, else "no reason recorded"), a blue "69 in the Azure
  list" tag when part of it is closed by a cloud list, short names, and at most
  two lines.
- Providers tab: the layer cards are buttons (no underlined text), and jumping
  to a card leaves room for WHM's fixed header.

## 1.13.1 — 2026-10-07

**Overview and History simplified:**

- The *Rules* card is gone from Overview (the same values are in Settings →
  Thresholds).
- The 7 / 30 day choice sits in the chart's header instead of its own line.
- The *Active block bans* and *Needs review* cards lost their rings (they
  didn't say much); the permanent and temp list cards keep theirs.
- *Active block bans* hides filters with nothing in them (All and the selected
  one always stay).
- *Most blocked providers* on Overview shows the top 5 without the long
  explanation; the full ranking is in Providers.
- History folds runs of the same clean-up event in the same minute (temp bans
  removed, old blocks, UDP 443 fixes) into one row — "3 entries · Temp ban
  removed" — that opens to the addresses.

## 1.13.0 — 2026-10-06

**Providers tab redesigned:**

- Three layer cards at the top — provider ban, cloud lists, allowed services —
  each saying whether it's on, how much it covers and whether something needs
  attention (providers CSF hasn't loaded, lists that don't download); a click
  scrolls to the card.
- Every layer card has the same shape: on/off in the header, a one-line
  summary, the long explanation folded under "How it works", then sections.
- Providers are added with a box (**Add and measure**) and removed with ×; the
  comma-separated field is gone. Each row shows CSF's state, the mode and
  **Measure impact** in one line.
- Provider ban and cloud lists pick blocked ports with the same control: *Web
  only* or *Selected ports*, with what stays open spelled out.
- Source tiles sit in an even grid with the address count, last download or
  download error. Every tile has an **Address** button that opens that source's
  download address(es) right below for editing ("Reset" puts the default back)
  — no plugin update needed when a provider moves its list.
- **Extra lists** for cloud lists (`CLOUD_EXTRA`, `name|https://url`, plain IP
  list or JSON) for companies that aren't built in.
- Every cloud list tile says how many attackers from the event log and the
  current bans are in that list — including lists that aren't selected (they
  are downloaded once a day just to count, never written to CSF), so you can
  see which ones are worth turning on.

## 1.12.8 — 2026-10-06

- **Microsoft 365 in Allowed services** (Outlook, Exchange Online). The new
  Outlook and Outlook mobile sync and send IMAP accounts' mail through
  Microsoft 365 servers; 6 of Microsoft's 16 Exchange Online ranges sit inside
  the Azure list. With this source on, mail ports (465, 587) can be added to
  the cloud list ports without cutting Outlook users off. The cloud list card
  warns when Azure is selected, mail ports are blocked and Microsoft 365 isn't
  allowed. (This source accepts ranges down to /12, as Microsoft publishes them.)

## 1.12.7 — 2026-10-06

Screens that know about each other:

- **Needs review:** when every attacker of a network is already in a banned
  provider or a cloud list but the attacks hit a port those don't block (SSH
  while only web is closed), the row says so and which ports to add.
- **Rankings:** a single ban counts as covered by a cloud list only when the
  attacked service's ports are in the list's port list (SSH attacks stay
  counted while only web is blocked).
- **Ban window:** a range inside an active cloud list says which ports the list
  already blocks, so a ban is only for the rest.
- **Bans inside a cloud list:** partial bans whose ports the cloud list also
  blocks are marked "inside a cloud list" and listed with the provider-ban ones
  in the Providers tab (Remove / Remove all).
- **Measure impact:** a successful POST from an address that isn't allowed shows
  the IP and **Add to allowed services** (goes into Extra addresses, applies on
  save); a client that calls itself Googlebot, Bingbot, DuckDuckBot… but isn't
  allowed says whether that source is off in Allowed services or the bot may be
  fake.

## 1.12.6 — 2026-10-06

- **Measure impact marks allowed services:** requests from addresses in the
  allowed services (DuckDuckBot, Googlebot, payment webhooks…) are tagged
  "allowed · duckduckgo — not blocked" in the non-browser clients and
  successful POST lists, and the summary says how many requests the ban won't
  touch because CSF lets them through first.

## 1.12.5 — 2026-10-06

- **The rankings know about cloud lists:** block and single bans whose IPs are
  in an active cloud list aren't counted (those servers are already blocked);
  a row shows how many are ("12 in a cloud list"). A provider whose bans all
  fall in cloud lists leaves the ranking and appears on the banned line as
  "Azure list" — e.g. Microsoft after switching from the AS8075 ban to the
  Azure list.

## 1.12.4 — 2026-10-05

- **Pause switch** (Settings → Schedule, `ENABLED`): while paused, runs add no
  bans and send no warnings, and the provider ban and the cloud list ban are
  removed from CSF right away. Allowed services and existing block bans stay.
  Overview says it is paused and has a **Resume** button; resuming puts
  everything back as set.

## 1.12.3 — 2026-10-05

- **Cloud list ban never catches allowed services:** 23 of Google's crawler
  ranges sit inside Google Cloud ranges. CSF's allow list already comes first;
  now the allowed-service addresses are also taken out of the cloud set
  (`nomatch`), so Googlebot stays reachable even if the allow list were empty.
- Provider ban events show what changed ("removed: AS8075 · 5 providers in
  all") instead of the whole list each time.

## 1.12.2 — 2026-10-05

- **Azure in the cloud lists:** Microsoft's AzureCloud addresses (all Azure
  datacenters). Microsoft publishes the file weekly under a new name; the tool
  reads the current link from the download page (a direct .json address can be
  entered instead). Bingbot's addresses are inside AzureCloud: the card warns
  when Bing isn't on in Allowed services. Narrower than banning AS8075, which
  also holds Outlook, Office 365 and Teams.
- **Measure impact also shows why the provider is there:** how many of its IPs
  were banned (from the event log), the top ban reasons, the services attacked,
  and whether the web-only port list is enough or other ports are hit too.
- Provider ban events no longer list the one-time UDP 443 fix of partial bans;
  newest first.

## 1.12.1 — 2026-10-05

- **Needs review groups a suspicious network's IPs by announced range:** when
  most of them (60%+) sit in one range the owner announces between /17 and
  /23, the row says so and offers **Ban announced range** next to *Ban
  network*. The IP lines of new warnings carry their announced range; the
  owner cache keeps it (filled in as blocks are looked up again).
- **Bans inside the provider ban:** each row names the provider (linked to
  bgp.he.net) and the range opens its IP card. On Overview, the banned
  provider badges open the Providers tab.
- Cloud list texts say what the lists are: servers the cloud companies rent
  out to anyone, not your visitors.

## 1.12.0 — 2026-10-05

- **Cloud list ban (experimental, Providers tab):** blocks the addresses cloud
  companies rent out to anyone (virtual servers), from the lists they publish — Google Cloud,
  AWS (EC2 only), Oracle Cloud, DigitalOcean, Linode and Vultr — on ports you
  choose (default web: TCP 80, 443 and UDP 443). The providers' own services
  aren't in these lists (the Google Cloud list has no Googlebot or Gmail), so
  it reaches cloud servers announced under a provider's main ASN without
  banning that ASN. `tools/cloud-ban.sh` loads the lists into an ipset and adds
  one rule at the end of CSF's `LOCALINPUT` chain, after the allow list; only
  new incoming connections are dropped, so this server's own connections to
  those clouds keep working, and its own IPs are excluded. A line in
  `/etc/csf/csfpost.sh` restores the rule when CSF restarts (an existing
  Imunify360 line stays last). Lists are refreshed daily; source addresses can
  be edited; a list that can't be downloaded for 3 days is reported. Turning it
  off removes the rule, the set and the line. Needs review, the IP card
  (result line) and the weekly summary know about it.
- **Ban announced range** on the IP card: when the range the owner announces is
  between /17 and /23 (176.88.120.0/21), it can be banned instead of the whole
  /16 — same window as the /16 ban (what's inside, whitelist, partial ban,
  removing covered entries), "Change ban" and "Remove ban" work on it.

Provider ban everywhere:

- **Banned providers leave the rankings.** Most blocked providers (CSF, Other
  blocks, Imunify) and the weekly summary rank only providers that aren't
  banned in CSF (`CC_DENY` / `CC_DENY_PORTS`), so the list doesn't fill up
  with them and the suggestion always points at the next one. A line under the
  list names the banned ones and what is blocked for each ("everything" or the
  port list); a provider CSF hasn't loaded yet is flagged.
- **Needs review drops what the provider ban already blocks.** A suspicious
  network or skipped block is left out when every attacking IP belongs to a
  banned provider and the ban covers the attacked service (*Everything*, or a
  port list that holds that service's ports: a Web-only ban covers web
  attacks, not SSH ones). The run doesn't send a warning for it either; the
  log says why.
- **The weekly summary has a Provider ban card**: banned providers, what is
  blocked, ranges loaded by CSF, the allowed-services address count with the
  last download, and sources that couldn't be downloaded for 3 days.
- Overview's *Active block bans* card shows how many providers are banned,
  linking to the Providers tab.
- **Bans inside the provider ban are marked** ("inside a provider ban" in
  Active block bans) when the ranges CSF loaded for a banned provider hold the
  whole range and the provider ban blocks everything the ban blocks (a full ban
  needs *Everything*; a partial ban needs its ports in the port list). The
  Providers tab lists them with **Remove** and **Remove all**; entries a manual
  ban had removed are restored.
- "Source addresses" is now "Show and edit source addresses".
- A source that fails is reported 3 days after its **first failure** (a source
  that never downloaded is no longer reported on the first run).
- "Source addresses" no longer overlaps the source tiles.

## 1.11.0 — 2026-10-05

- **New Providers tab** (Overview · History · Providers · Settings): provider
  ban and allowed services, next to the most blocked providers — **Ban…** on a
  row adds it to the list and measures the impact — and the provider ban
  events. It moved out of Settings; Overview's provider card links to it.
- The "ban the whole provider" suggestion (providers with 5+ block bans) no
  longer tells you to edit CSF by hand: **Add to provider ban** opens the
  Providers tab with the provider added and its impact measured.
- **IP card says the result first**: "can connect — the whitelist comes before
  every ban", "blocked on every port (CC_DENY FR)" or "only Web is blocked;
  other connections are open". Raw CSF lines are folded under "CSF line". When
  the network is already fully blocked it says why there are no ban buttons; a
  provider rule whose addresses CSF hasn't loaded yet is flagged.
- **Removing a ban restores the removed entries by default**, lists them, and
  says that unticking unbans them too.
- **Change ban** says what the ban is now and disables **Change** while the
  selection matches it.
- The partial-ban suggestion in the ban dialog has its own button ("Block only
  SSH"). "Remove covered entries" is two lines; the rest is under "Details".
- One name for blocks made permanent after coming back: "Came back, permanent"
  (table, chart, History).
- Watched blocks: the column is "Watch ends", and the card gives the live number
  of temp bans that makes a block permanent.
- Active block bans mark blocks inside a country or provider ban; a temp ban's
  remaining time sits under its badge instead of being cut off.
- The save dialog says provider settings apply right away and the others on the
  next run. The threshold-impact line no longer covers the value field.
- History no longer shows the first run's events twice (once from the event
  log, once rebuilt from the plain log); its cache is rebuilt once.
- **Allowed services show when they were last downloaded** (at the top of the
  card, and per source on each tile with its address count).
- **Source addresses can be edited** under "Source addresses": if a provider
  moves its list, type the new address; "Reset" goes back to the built-in one
  (`SVC_URLS`).
- **A source that can't be downloaded for 3 days is reported**: mail once a
  day, Slack when it starts and when it is fixed, a bar on Overview and an
  event in History. The previous list stays in csf.allow meanwhile.
- Provider rows in the Providers tab are aligned: name and CSF state on the
  left, mode and **Measure impact** on the right of every row.

## 1.10.2 — 2026-10-05

Fixes from a full logic and consistency review:

- Provider ban never overwrites CSF's `CC_DENY_PORTS_TCP/UDP` when it didn't set
  them: with only *Everything* providers, your own port list was emptied on the
  second run. The previous values are saved only when the plugin first writes
  the shared list, and restored only then.
- With the shared port list in conflict, a provider moved from *Everything* to
  *Port list* stays banned (in `CC_DENY`) until the conflict is resolved.
- An empty port list or source list stays empty instead of falling back to the
  default (an empty UDP list no longer blocks UDP 443).
- If no allowed-service list can be downloaded, it is retried at most hourly
  instead of on every run (which held the run lock for minutes).
- If CSF's ASN data couldn't be downloaded after a refresh, the previous file is
  put back.
- **Measure impact** counts all web logs (they were split into batches and only
  the last batch was counted) and only the lines of the last 24 hours.
- This server's own provider: the last known value is used when DNS can't be
  queried. lfd restarts no longer inherit the run lock.
- A service list that shrinks by more than half is accepted after the same
  result three times in a row (it was kept on the old list forever).
- Ignored blocks were counted in the threshold-impact numbers in Settings.
- Panel: the provider list field no longer rewrites your text while typing;
  the port fields keep their help text; reordering lists no longer counts as a
  change; "Working…" stays until the provider settings are applied (and doesn't
  leave controls disabled); a busy run is reported as "applied on the next run".
- Colors: a partial manual ban is blue in History, a removed provider ban is
  neutral, the "repeats" badge on suspicious networks is amber.
- Phone: allowed-service tiles wrap instead of overlapping; the chart's day
  breakdown is centered for middle bars; wider value axis.
- "Son ziyaretinizden beri" (formal you) in Turkish.
- From a usability review on rendered screens: the restore option counted one
  entry too many (the copy's header line); the IP card no longer says a
  whitelisted block will be banned automatically (it never is — it goes to To
  review); the temp-ban time on the IP card is in the panel's language; "Ban
  anyway" says the whitelisted addresses stay open instead of "nothing"; the
  provider port fields show examples instead of values that look real; the
  automatic block ban comment no longer repeats "do not delete".

## 1.10.1 — 2026-10-05

- **Provider ban: what to block is chosen per provider** — *Port list* or
  *Everything*. CSF has a single port list for port-limited bans, so *Web only* /
  *Selected ports* is shared by the providers on *Port list*; the screen says so.
  Up to 50 providers. A provider in `CC_DENY` set up by hand is adopted as
  *Everything*.
- Fixed: saving one provider setting left the others on "follow CSF", so a later
  change to CSF's port list by hand was taken as the wanted list. Saving any of
  them now writes them all. When the shared port list conflicts, providers the
  plugin had already applied there stay in place.
- **Measure impact** can be hidden again, and measured again.
- Allowed services: UptimeRobot, Pingdom and StatusCake (site monitoring).

## 1.10.0 — 2026-10-05

- **Provider ban (experimental), managed from Settings → Provider ban.** Bans a
  provider by AS number with CSF: web only (TCP 80, 443, UDP 443), selected
  ports, or everything. **Measure impact** first shows the provider's requests
  to your sites over the last 24 hours (codes, successful POSTs such as payment
  notifications, non-browser clients, by site). Saving writes the setting to CSF
  at once and restarts lfd so the address sets fill; the screen shows how many
  ranges are loaded. Turning it off removes only what the plugin added; a shared
  `CC_DENY_PORTS` port list used differently by another entry blocks the change
  and says why; this server's own provider is never banned. A provider ban set
  up by hand in CSF is adopted.
- **Allowed services** in the same section: Google, Bing, Apple, DuckDuckGo,
  OpenAI, Stripe and Mollie lists plus your own entries, written to a file
  included from `csf.allow` and refreshed daily; per-source counts and last
  update on screen.
- The wanted state lives in `config.env` and every run makes CSF match it, so a
  restored `config.env` brings both back after a server move.
- Values with spaces are written to `config.env` quoted.

## 1.9.18 — 2026-10-05

- Once a day the run does two upkeep jobs, so no separate cron lines are needed:
  - refreshes the published service addresses when `tools/services-allow.sh`
    is in use (its include line is in `csf.allow`);
  - with an ASN ban (`CC_DENY` / `CC_DENY_PORTS`), refreshes CSF's ASN data when
    it is older than 25 days. lfd downloads `ip2asn-combined.tsv` only when it
    is missing, so an ASN ban otherwise keeps using old addresses; the file is
    moved aside and lfd restarted, which downloads current data (put back if lfd
    can't be restarted).

## 1.9.17 — 2026-10-05

- New `tools/services-allow.sh`: keeps the addresses that services publish
  (Google's crawler and fetcher lists, Mollie, plus your own entries) in a file
  included from `csf.allow`, so a provider-wide ban such as a cloud ASN in
  `CC_DENY_PORTS` doesn't cut them. Plain addresses (ipset), keeps the previous
  list when a download fails, refuses ranges wider than /16, restarts CSF only
  on change. See README, "Allowing published service addresses".

## 1.9.16 — 2026-10-05

- Pressing **Ban** (or any action) dims the action buttons right away with a
  "Working…" note, instead of only after the server finished; then "Done,
  updating the list…" until the new state arrives.
- Each manual action writes its duration to the log, split by CSF call
  (e.g. `Manual action time (ban16 104.208): 14,2 s · csf -r 1× 9,1 s ·
  csf -tr 5× 4,0 s`), so a slow ban shows where the time went.

## 1.9.15 — 2026-10-05

- A suspicious network warning sent earlier the same day, before a partial ban
  was added, no longer holds back a new warning: attacks that come in after the
  partial ban (e.g. on services it leaves open) are reported in the same run
  instead of the next day.
- **One period for the cards and the chart.** The 7 / 30 days choice moved above
  the summary cards and now sets both: each card's change is over the chosen
  period (block bans added minus removed, items flagged vs the period before,
  list fill vs N days ago). If the plugin is newer than the period, it says the
  comparison is since install.
- **Colors reworked: one meaning, one color everywhere** — badges, History icons,
  the IP card and the chart: red full ban, violet made permanent, teal temp ban,
  blue partial ban, amber suspicious network, gray whitelist skip. Indigo stays
  for buttons and tabs only. Before, a block ban was green in History, indigo
  in the chart and gray in the table, and partial and temp bans shared orange.
- **Activity chart redrawn**: value axis with dashed grid lines, slimmer bars,
  thin gaps between stacked parts, rounded only on top; types with no events in
  the period are dimmed in the legend. The day breakdown opens beside the bar
  so its date is never cut off.

## 1.9.14 — 2026-10-05

- **Partial bans on the web also block HTTP/3.** HTTP/3 (QUIC) runs on UDP
  443, which LiteSpeed (and newer Apache/nginx) can listen on; a web partial
  ban now blocks UDP 443 as well as TCP 80/443, and an exception that keeps the
  web (or outgoing web) open allows UDP 443 in both directions. Partial bans
  and exceptions added before this version get the missing line on the next
  run, once; History shows it as **Ban completed**.
- **Suspicious network warnings after a partial ban.** On a network with a
  partial ban, only bans added after it are counted. If they still reach the
  threshold, the warning says whether the blocked services were attacked again
  (with the command to check the rule is loaded) or other services were (a full
  ban may fit better). The old singles that led to the partial ban no longer
  repeat the warning, and such repeated warnings leave To review.
- **No more daily repeats with nothing new.** A network is reported again only
  when an IP came in that wasn't in its last warning; until then it stays in To
  review.
- **Buttons no longer look unresponsive after an action.** Until the new state
  arrives, action buttons are dimmed and a "Done, updating the list…" note
  shows; then the buttons come back with the right labels (e.g. **Change ban**).
- Whitelist notes name the file an entry really comes from when `csf.allow`
  includes it, e.g. `csf.allow → imunify360.txt: 139.59.43.2` (Imunify360's
  static whitelist), so it can be found.
- `tests/durum-tablosu` also checks the engine: UDP 443 lines, exceptions, the
  one-time upgrade and the warning after a partial ban.

## 1.9.13 — 2026-10-04

- **No more ban buttons that would change nothing.** A country or ASN ban
  (`CC_DENY`) now counts as covering: the IP card no longer offers to ban the
  block (or the network, when the announced prefix spans it), and the ban
  dialog says the range is already blocked by `CC_DENY`.
- History follows the same rules as the IP card and Overview: an item inside a
  range banned by another source, or inside a country ban, gets no ban buttons;
  an IP inside a banned block still offers **Ban network (/16)**; a block with a
  temp ban offers **Ban the block permanently (/24)** and, if it is watched,
  **Make permanent**.
- The ban button for a block with a temp ban now says **Ban the block
  permanently (/24)**.
- New `tests/durum-tablosu/calistir.sh`: prints which actions each screen offers
  in every ban state and checks them against rules (see README, Development).

## 1.9.12 — 2026-10-04

- **History rows have actions.** Each row gets a **⋯** menu with what can be
  done with that item now — based on its current state, not on the old record:
  ban, change ban, remove, make permanent, stop watching, ignore, **Show in
  Overview** (opens and highlights the row there) and the IP card. The newest
  row of each item says its current state ("banned now", "inside the … ban",
  "in To review", "watched", "no longer banned").
- **Since your last visit → Show** goes straight to the item in Overview when
  everything new is about one item that is still there; otherwise to History.
- With a partial ban in place, ban buttons say what they do: **Change ban**
  for the same range (opens with the current partial ban), **Ban the whole
  block (/24)** for a block inside a partially banned network. A suspicious
  network warning older than the partial ban added for it leaves To review; a
  new warning after it shows up again with a note.
- To review: the attacked services and the single-block suggestion come before
  the owner name, so they stay visible when the line is cut.

## 1.9.11 — 2026-10-04

- Ban reasons marked `(PERMBLOCK)` — LFD making an IP permanent after too many
  temp bans — are counted as "banned repeatedly" instead of an unknown reason.
  They name no service, so they no longer hold back the partial-ban suggestion
  (e.g. a network attacked only on the web, where some IPs were also escalated
  by LFD, now gets the "only Web" suggestion).

## 1.9.10 — 2026-10-03

- **Suggestions from the range's own attacks.** The service buttons of the ban
  window show how many IPs of the range attacked each service, read from the
  ban reasons LFD wrote (single bans, temp bans and the recorded IPs of the
  block bans inside; e.g. "(sshd) … [LF_SSHD]" → SSH). **Selected services**
  preselects only the services that were attacked, and says so; with no
  recorded reasons nothing is preselected. Port scans suggest "Everything".
  **Everything except** preselects nothing and warns when a service you keep
  open was attacked from the range. (Before, a fixed set was preselected.)
- **More suggestions from the data already collected:**
  - Ban window, *Everything*: when the attacks from the range only hit one or
    two services, it suggests a partial ban that blocks just those (one click
    switches to *Selected services*).
  - Remove ban window: when and why the ban was added; for a partial ban, new
    bans that came from the range to other services since then, with a
    **Change ban** shortcut.
  - IP card → **Block status**: how many single / temp bans the IP's block has
    and how many more until it is banned automatically.
  - Settings → Thresholds: changing a threshold shows how many more blocks (or
    networks) the current entries would ban or report at the new value.
  - To review, suspicious networks: which services were attacked, and when most
    singles sit in one block, a suggestion and a button to ban just that block.
- **Suspicious networks count permanent and temp single bans together** (each IP
  once). A network attacked through both lists — e.g. 2 IPs LFD made permanent
  and 4 temp-banned ones, each below the threshold on its own — is now reported.
  The warning, To review and History show the split ("2 permanent · 4 temp").
  The separate temp threshold (`THRESHOLD_TEMP_16`) is gone; `THRESHOLD_16`
  covers both. /16 networks are still never banned automatically.
- The "entries removed" and "entries restored" counts of a manual ban now
  include the partial bans inside it (a split partial ban counts once); before,
  only single and range bans were counted.

## 1.9.9 — 2026-10-03

A review of the manual ban features added in 1.9.7–1.9.8.

- **Large bans no longer time out.** Covered entries are removed in one locked
  rewrite of `csf.deny` and one `csf -r` (instead of one `csf -dr` each), and the
  restore copy is written before anything is removed. Restoring works the same
  way. The steps are ordered so an interruption never leaves a range open or
  loses saved entries.
- **Files without a final newline:** a line added to `csf.allow` or `csf.deny`
  could stick to the previous line's comment, and removing it later could take
  that line with it. Every write now keeps lines separate.
- A wider ban now also removes (and saves) the allow rules and partial bans of
  CSF Auto-Group bans inside it; before, their ports could stay open.
- "Everything except" bans keep their **other ports**: shown in Active block
  bans, the IP card and History, and kept by **Change ban**.
- A failed write is reported as an error instead of success; Change ban writes
  the new state before removing the old one.
- Restoring keeps entries that could not be put back instead of losing them;
  an old restore copy is never attached to a new ban.
- Restored automatic block bans don't count the time spent under the manual ban
  toward their age, so "remove old block bans" doesn't delete them right away.
- Leftovers of manual bans removed outside the plugin (e.g. in the CSF UI) —
  restore copies and allow rules — are cleaned up on the next run.
- **List usage now counts like CSF:** lines marked "do not delete" don't count
  toward `DENY_IP_LIMIT` (CSF skips them), so the usage shown is the real one.
  The ban window's "lines freed" follows the same rule.
- Switching a full ban to partial is recorded as **Ban changed** (with the
  number of restored entries), not as a new ban.
- A suspicious network with a partial ban says so in To review and in the
  warning email.
- Manual bans no longer weigh as attack evidence in **Most blocked providers**.
- The `/16` whitelist check is bounded (at most 30 blocks and 30 reverse-DNS
  lookups), so the window opens quickly even for busy networks.
- **History → Since your last visit** lists everything since then, removals and
  changes included (it used to show a ban but not its removal).
- Panel texts: the new windows use the same polite form as the rest of the
  plugin; partial bans get their own removal text; English uses "network" for a
  `/16` (e.g. *suspicious network*, *Ban network (/16)*) and "range" only in the
  general sense. Narrow screens: the mode buttons wrap instead of overflowing.
- Command line: actions refuse `--dry-run` instead of partly writing.

## 1.9.8 — 2026-10-03

- **What to block** in the manual ban window (`/24` and `/16`): **Everything**,
  **Selected services** (only connections from the range to Web, SSH, FTP,
  cPanel · WHM · Webmail, incoming mail, mail sync, DNS or any other ports and
  ranges are blocked) or **Everything except** (a full ban that keeps the chosen
  services open, outgoing mail and outgoing web included).
- Partial bans are written as port-limited `csf.deny` lines and shown as
  *partial* in Active block bans (with a **Partial** filter), on the IP card and
  in History; they don't cover the range, so nothing inside is removed.
- "Everything except" adds two-way allow rules to `csf.allow` for each service
  (CSF drops replies from a banned range otherwise), including FTP's passive
  port range; they are removed together with the ban.
- The window explains dependencies between services: mail and web may need DNS
  when this server hosts the DNS for its domains; cPanel addresses such as
  `cpanel.example.com` go through the web port.
- **⋯ → Change ban** for CSF Auto-Group bans: change the open services, switch
  full ⇄ partial (switching to partial restores what the full ban removed).
- SSH is offered on this server's real SSH port.
- A **Blocked / Stays open** summary under the choices says in plain words what
  the selection does.
- **Fix:** a manual `/16` ban now runs the same whitelist checks as a `/24`:
  besides overlapping entries, the blocks inside with single bans are checked
  against `CC_IGNORE` / `CC_ALLOW` and `csf.rignore` (e.g. Googlebot).
- New command-line options: `--mode all|svc|exc`, `--svc`, `--ports`, `--replace`.

## 1.9.7 — 2026-10-03

- **Ban a /16 from more places:** **⋯ → Ban range (/16)** in Active block bans
  and Watched, and **Ban block (/24)** / **Ban range (/16)** on the IP card.
- **One ban window for /24 and /16:** before banning it lists what is inside the
  range (block bans, single bans, temp bans, watched blocks, other ranges,
  port-limited rules), what happens to each, and any whitelist overlap.
  **Remove covered entries** (on by default) clears every permanent entry inside
  (`do not delete` ones and other ranges included) and the temp bans, and says
  how many lines each list frees. The removed IPs and reasons are kept with the
  new ban, and History shows how many entries were removed.
- **Undo:** the removed permanent entries are saved. Removing the ban later
  offers **Restore the N entries removed when this ban was added**, which puts
  them back exactly as they were (comments, dates, `do not delete`). Temp bans
  are not restored.
- A range containing one of this server's own IPs can no longer be banned, not
  even with "Ban anyway".
- **IP card:** shows every level at which CSF blocks the IP (single, `/24`,
  `/16` or other range, port-limited rules, `CC_DENY` / `CC_DENY_PORTS` country
  or ASN) instead of only the first covering range.
- Blocks inside a wider ban are tagged *inside /16* in Active block bans and
  Watched; a watched block inside one no longer offers "Make permanent".
- **Fix:** a port-only rule in `csf.allow` that opens a port to everyone (e.g.
  `tcp|in|d=80|s=0.0.0.0/0`) was read as "the whole internet is whitelisted",
  which stopped all block bans. Such rules are now port rules, not whitelist
  entries; port rules for a specific address still protect it.
- **Fix:** manually banning a `/24` with no single bans in it could fail the
  `CC_IGNORE` / `CC_ALLOW` check.
- New command-line mode: `--inside A.B.0.0/16|A.B.C.0/24` shows what a manual
  ban would cover; `--action ban16|ban24 … --keep` bans without removing the
  covered entries; `--action unban CIDR --restore` restores them.

## 1.9.6 — 2026-10-02

- **History** and **Settings → Settings history** reach back to the start of
  the event log. They used to see only the latest 300 entries; now the latest
  300 load first, **Show more** loads the page before, and new entries are
  added on each refresh. Entries that share a second at a page edge are never
  lost or shown twice.
- The page's status data no longer carries the IP lists of the latest events,
  so it loads lighter. IP lists come with the History pages; active and
  watched blocks still get theirs from their own ban records.
- New command-line mode: `--events latest|after|before [TIME] [N]` prints a
  page of the event log as JSON.

## 1.9.5 — 2026-10-02

- Removed fetching IPs from the LFD log ("IPs" on blocks older than the event
  log, the `--history` mode and its cache). Every ban is recorded in the event
  log with its IPs and reasons, so a fresh install never needs it; it only
  served blocks left over from versions before the event log. Those now show
  without IPs, and the IP card says when a watched block's reason isn't
  recorded. The `LFD_LOG` setting is no longer used.

## 1.9.4 — 2026-10-02

- "IPs" (fetching a block's IPs from the LFD log) is offered only for dates the
  LFD log still covers; for older blocks it used to end in "no records left in
  the LFD log". This only affects installs upgraded from versions before the
  event log; fresh installs record every ban with its IPs and reasons.

## 1.9.3 — 2026-10-02

- The reason line under each Watched block is removed again (it made the table
  busy). **Why a block is banned or watched** is shown where you look it up:
  **⋯ → IPs** lists the IPs and reasons, and the IP card shows the covering
  block's state, date and main ban reason (and the IP's own reason).
  When the reason of a watched block isn't recorded (watched since before the
  event log started), the IP card says so instead of showing only the date.
- The ban records of older active and watched blocks are now read too (the
  page used to read only the latest 300 entries of the event log), so their
  IPs show up without going back to the LFD log.
- **Most blocked providers → CSF** shows each provider's most common ban reason,
  like the Imunify tab does.

## 1.9.2 — 2026-10-02

- **Update check:** Settings → Server asks GitHub right away when its result is
  older than two minutes; "Last checked" shows when GitHub was really asked; the
  "Update available" banner appears without reloading the page, even while a run
  is in progress or settings are unsaved.
- **Watched:** each row says why the block is watched (temp block ban: number of
  IPs and the most common ban reason); the IP card shows it too.
- A row's ⋯ menu opens upwards when there is no room below (last rows of a
  table no longer get cut off).
- The hover underline of an address is only as wide as the address.

## 1.9.1 — 2026-10-02

- Same elements behave the same everywhere:
  - every state badge explains itself on hover (Active block bans, To review,
    History), including what "do not delete" and "repeating" mean;
  - the button that fetches older IPs from the LFD log is called **IPs**
    everywhere (it was "Details" in To review and History);
  - addresses in Ignored open the IP card like everywhere else;
  - relative times ("5 d ago") show the full date on hover.

## 1.9.0 — 2026-10-02

### Notifications
- **HTML emails.** Alert emails, the weekly summary and the test email are now
  HTML (cards and tables, the plugin icon embedded) with a plain-text part.
  Built to render in desktop Outlook as well as Gmail and Apple Mail. Sent
  through `sendmail`; servers without it fall back to plain text via `mail`.
- **Slack.** Firewall problems, list usage, run notices and the weekly summary
  can go to the Slack address set in WHM. The address is read from WHM at send
  time and never stored by the plugin. Messages look like WHM's own (coloured
  card: red for problems, orange for the temp list, green when resolved).
  Urgent ones go right away (once when they start, once when resolved); run
  notices are collected into at most one message per hour.
- **Notification channels** setting: all channels set in WHM (email + Slack,
  default), email only, or Slack only. Nothing arrives twice.
- **Alert email address** can follow WHM's contact address (`ALERT_MAIL=whm`,
  the new default).
- The weekly summary shows emails and settings changes separately, adds the
  owner, IP count and main ban reason to new block bans and watched blocks, and
  explains the expected run count.

### Plugin
- **⋯ → IPs** on every active block ban and watched block: the IPs and ban
  reasons behind it; for older bans fetched once from the LFD log and kept.
- **ModSecurity ban reasons** show the rule's message
  (`ModSecurity 1302: WP LOGIN VIEW RATE LIMIT…`), from cPanel's hit log
  (`sqlite3`) or the rule file.
- Temp block bans show their time left in the state badge; the *Added* column
  means the same thing for every row.
- Settings history has filters; History rows open the IP card from the address.
- Summary cards stay in four columns inside WHM next to its menu; on phones, IP
  lists show the ban reason on a second line and the settings menu is aligned.
- Clearer texts throughout (both languages), a short glossary on the Rules card
  and in emails, and "Most blocked providers" instead of "Top attacking".

### Engine
- **Imunify360 whitelist** is respected: a `/24` containing an IP on the
  server's Imunify360 whitelist is skipped like a CSF whitelist hit.
- `csf.rignore` entries are matched like LFD does (as regular expressions), so
  entries such as `.*\.googlebot\.com$` now protect those IPs here too.
- Fixed: with Turkish selected, the email check rejected addresses containing
  "i" (Turkish locale ranges); dates and IP checks are locale-independent now.
- Fixed: on Bash 5.2+, `&` in text replacements broke HTML/Slack escaping.
- English messages use proper singular/plural ("1 block ban", "3 block bans").

### Installer
- Accepts `whm` and local addresses (e.g. `root`) for the alert email.

Earlier versions: see the git history.
