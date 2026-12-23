# VELTRIX OSINT CLI

`veltrix` is the command-line tool of VELTRIX OSINT for analysts who work in a terminal, in
scripts or in CI pipelines. It is a standalone Python program: it needs no web application, no
API server and no database server.

**Status: version 0.19.0.** This version provides:

- the configuration, profiles and secrets, kept in the **system keyring** when one is available;
- investigations and their authorized scope, which can **change over time** (targets added or
  removed, end extended, direct contact allowed or withdrawn), each change with its reason, kept
  in a history that reports show;
- the local audit trail;
- **passive collection** with seventeen built-in plugins (DNS, RDAP domain, Certificate
  Transparency subdomains, reverse DNS, RDAP IP, email DNS configuration, threat lists, GreyNoise,
  Shodan InternetDB, URLhaus, ThreatFox, AlienVault OTX, VirusTotal, usernames by API, usernames on
  some 550 sites, declared links);
- **threat intelligence**: public threat lists (Tor exits, Feodo Tracker, Spamhaus DROP,
  OpenPhish) compared **locally**, without sending the target, and two reputation services for
  IP addresses (GreyNoise community, Shodan InternetDB), all without an API key; with a free
  abuse.ch key, **URLhaus** and **ThreatFox** reports; with your keys, **AlienVault OTX** community
  reports and **VirusTotal** verdicts (lookups only, never a submission);
- **people intelligence**: public accounts carrying a username on ten platforms, through their
  public APIs, and on **some 550 more sites** from their profile pages, with the rules of the
  Sherlock project, each rule checked against a known account and a made-up name before a result
  is believed; with data minimization (no names, biographies, avatars or locations kept, and no
  profile page stored);
- **social intelligence**: the links an account holder declares on GitHub, Codeberg,
  mastodon.social and Keybase, and those the platform verified (Mastodon rel=me, Keybase proofs),
  without collecting any post;
- **direct collection**, only when the scope authorizes it, with two plugins: web technologies
  and protective headers of a site, and its TLS certificate;
- **files**: images and documents the analyst adds to an investigation, kept as evidence and
  analysed **offline, in an isolated process** (image metadata, GPS position, PDF and Office
  document metadata);
- **robust collection**: plugins run side by side (`--jobs`), a failing source is asked again
  with a growing wait, each plugin has a time budget, and an interrupted collection keeps its
  finished runs and resumes with `--skip-recent`;
- the stored observations;
- **entities and relations** computed from the observations, observed and inferred kept apart;
- **evidence**: every raw response received from a source, kept with its SHA-256 hash and
  verifiable at any time, and **sealed**: a signed, chained manifest of every hash, checkable
  on another machine, and **timestamped** by an RFC 3161 authority when you choose one;
- **notes and hypotheses** of the analyst, kept apart from the facts;
- **collection presets** (`collect --preset threat`, `discreet`…), built in or your own;
- **reports** in JSON, Markdown and HTML, built from the stored data, and a **STIX 2.1 export**
  with a TLP marking, for MISP, OpenCTI and other threat intelligence platforms;
- an interactive console with a start-up banner;
- help, messages and errors in English and French, and a **detailed help** of each command
  with examples (`veltrix help collect`);
- **filters** on every list (`--since`, `--search`, `--min-confidence`, `--plugin`…) and a
  **CSV output** for spreadsheets.

See [Limitations](#limitations-of-this-version).

## Architecture decision

`CLAUDE.md` describes a single Core Engine that both the web application and the CLI would use.
For the CLI, the project owner chose a **standalone CLI** on 2026-12-22. All its logic lives in
the `veltrix_cli` package, with no dependency on the web frontend or on a future backend.

Consequences:

- The CLI keeps its own layers, and commands never touch the database directly:

  | Layer | Contents |
  |---|---|
  | `domain` | targets, scope |
  | `services` | investigations, collection, observations, correlation, reports, audit, doctor |
  | `storage` | SQLAlchemy, Alembic |
  | `plugins` | contract, discovery, built-in plugins |
  | `net` | guarded network clients |
  | `commands` | Typer |

- If a FastAPI backend is built later, it will have to share this logic with this package,
  for example by moving `domain`, `services`, `plugins` and `net` into a library both use.
  Until then nothing is duplicated, because the web side has no collection engine.

## Installation

Python 3.12 or later and [uv](https://docs.astral.sh/uv/) are required.

```sh
cd cli
uv sync                 # creates .venv with the pinned versions of uv.lock
uv run veltrix --help
```

To install the `veltrix` command for your user, from the repository root:

```sh
uv tool install ./cli
veltrix doctor
```

## Console and banner

`veltrix` run alone in a terminal opens the **interactive console**, in the spirit of
msfconsole. It first prints the start-up banner:

- an ASCII-art logo, drawn with pyfiglet in a random font at each start, in a yellow gradient;
- a block of real figures: version, enabled plugins, available modules, active investigations;
- a tip.

When a figure cannot be read, the banner shows `?` rather than an invented value.

```text
veltrix > use INV-0001
veltrix (INV-0001) > collect
veltrix (INV-0001) > observations list --type email.
veltrix (INV-0001) > back
veltrix > exit
```

| Console command | Effect |
|---|---|
| `use INV-0001` | Select an investigation. `collect`, `observations list`, `runs list`, `investigation show` and `investigation close` then use it. |
| `back` | Clear the selection. |
| `banner` | Show the banner again. |
| `clear` | Clear the screen. |
| `help`, `?` | The console commands, then every veltrix command with its sub-commands. |
| `help COMMAND` | Full help of a command, e.g. `help collect` or `help evidence seal`. |
| `exit`, `quit`, Ctrl+D | Leave the console. |

Any other line runs as a `veltrix` command, for example `--json investigation list`.

- **History.** It is kept in the data directory, readable by you only, because it can name
  targets.
- **When the console opens.** It needs a terminal. In a pipe or a script, `veltrix` alone
  prints the help instead. `VELTRIX_NO_CONSOLE=1` disables it.
- **Showing the banner again.** `veltrix banner` prints it, but never in JSON or quiet mode.

## Languages

The help, the table headers and the messages of the commands exist in **English and French**.
The language is chosen in this order:

1. `--lang en` or `--lang fr`;
2. the `VELTRIX_LANG` variable;
3. the `language` setting of the profile (`veltrix config set language fr`);
4. the system locale (`LC_ALL`, `LC_MESSAGES`, `LANG`).

Errors are translated too, including the usage errors Typer prints itself ("No such option",
"Missing argument"…). Some texts stay in English on purpose:

- in JSON mode (`--json`), the `error` and `hint` fields, so scripts get a stable wording;
- the errors of the network layer and of plugins, stored with the runs as data (for example
  "crt.sh answered HTTP 502");
- an unusual Typer error whose wording is not in the translation table.

## Help

```sh
veltrix help                      # every command
veltrix help collect              # what collect is for, its options, examples, points to know
veltrix help evidence seal        # a sub-command
veltrix --json help report        # the same, as JSON
```

`veltrix help COMMAND` (or `help COMMAND` in the console) explains a command in plain words:
what it is for, its usage and options (read from the command itself, so always exact), examples
to copy and the points to know. `COMMAND --help` still lists the options only.

A test checks that every command has a guide in both languages, and that every example only
uses commands, options and choices that exist.

## Commands

| Command | What it does |
|---|---|
| `veltrix` | Opens the console (in a terminal). |
| `veltrix help [COMMAND…]` | Detailed help of a command, with examples. |
| `veltrix version` | Version of the CLI and of Python. |
| `veltrix doctor [--network]` | Checks Python, the configuration and its permissions, the data directory, the database schema and the plugins. |
| `veltrix investigation create \| list \| show \| extend \| close \| delete` | Investigations and their authorized scope. |
| `veltrix investigation scope add \| remove \| allow-direct \| passive-only \| history` | Changes of the scope, each with a reason (`-r`), and their history. |
| `veltrix collect [REF] [-t TARGET] [-m MODULE] [-p PLUGIN] [--preset NAME]` | Passive collection inside the scope. |
| `veltrix presets list \| show \| set \| remove` | Collection presets: named choices of modules and plugins. |
| `veltrix observations list [REF] [-t] [--type] [-p] [--source] [--min-confidence] [--since] [-q] [--sort] [-l]` | Observed facts with their source. |
| `veltrix runs list [REF] [-s success\|failed] [-p] [--since] [-l]` | History of collection runs, failures included. |
| `veltrix entities list [REF] [--type] [--origin target\|observed] [--scope in\|out] [-q]` | Entities: the targets and what their observations point to. |
| `veltrix relations list [REF] [--kind observed\|inferred] [-r] [-e] [--min-confidence] [--dot]` | Relations with their evidence; `--dot` prints a Graphviz graph. |
| `veltrix evidence list \| show \| export \| verify` | Raw source responses with their hash; `verify` recomputes every hash and checks the seals and their timestamps. |
| `veltrix evidence seal \| seals \| seal-export \| seal-check \| key` | Signed, chained seals of the evidence. |
| `veltrix evidence timestamp SEAL [--tsa URL] \| timestamps [REF]` | RFC 3161 timestamps of the seals. |
| `veltrix evidence tsa trust FILE \| list \| remove FINGERPRINT` | Roots of the timestamp authorities you trust. |
| `veltrix file add PATH [-i REF] \| list [REF]` | Images and documents added to an investigation, analysed by `collect`. |
| `veltrix note add \| list \| remove` | Notes of the analyst. |
| `veltrix hypothesis add \| list \| set \| remove` | Hypotheses of the analyst, with a status and a reason. |
| `veltrix report [REF] [-F html\|md\|json\|stix] [--tlp LEVEL] [-f FILE] [--force]` | Investigation report, or STIX 2.1 bundle, from the stored data. |
| `veltrix modules list \| info` | The 12 intelligence domains and the plugins that provide them. |
| `veltrix plugins list \| info \| check \| enable \| disable` | Installed plugins. `check` runs their health check and can contact their sources. |
| `veltrix audit list [-l N] [-a ACTION\|FAMILY.] [-r INV-0001] [--since] [--result]` | Local audit trail, newest first. |
| `veltrix config show \| path \| init \| get \| set` | Settings of the active profile. Secrets are masked. |
| `veltrix config secret set NAME [--stdin] \| list \| remove` | API keys and other secrets. |
| `veltrix config profile list \| use NAME [--create]` | Named profiles. |
| `veltrix db status \| upgrade` | Schema revision of the local database. |
| `veltrix banner` / `veltrix console` | Banner, console. |

Where a command takes `REF`, it accepts `INV-0001` or `1`. When it is omitted, the command uses
the investigation selected with `use`, read from `VELTRIX_INVESTIGATION`.

Global options go before the command:

| Option | Effect |
|---|---|
| `--json` or `-o json` | JSON on stdout. |
| `--csv` or `-o csv` | CSV on stdout, for a spreadsheet. |
| `-q`, `--quiet` | Only data and errors. |
| `-v`, `--verbose` | More details on stderr, for example the progress of `collect`. |
| `--debug` | Debug logs (JSON on stderr) and full tracebacks. |
| `-c`, `--config FILE` | Another configuration file. |
| `-P`, `--profile NAME` | Another profile for this run. |
| `--no-color` | No colours. |
| `--lang en\|fr` | Language of the help and messages. |

**Filters of the lists.** They combine, and all of them apply:

| Option | On | Keeps |
|---|---|---|
| `--since 2h\|7d\|2w\|2026-12-01` | observations, runs, evidence, audit | what was seen, run, received or recorded since then |
| `-q`, `--search TEXT` | observations, entities, investigations, notes, hypotheses | rows containing the text (case ignored, `%` and `_` taken literally) |
| `--min-confidence 0.6` | observations, relations | a confidence of at least that |
| `-p`, `--plugin NAME` | observations, runs, evidence | what this plugin found or ran |
| `--source NAME` | observations | facts from this source |
| `--sort entity\|type\|confidence\|recent` | observations | the order of the rows |
| `-s`, `--status success\|failed` | runs | successful or failed runs |
| `--origin`, `--scope in\|out` | entities | targets or found entities, inside or outside the scope |
| `-r`, `--relation`, `-e`, `--entity` | relations | one kind of relation, the relations of one entity |
| `-k`, `--kind`, `-t`, `--target` | evidence | one kind of evidence, the evidence of one target |
| `-a`, `--about` | notes, hypotheses | those about one entity |
| `--owner`, `-l`, `--limit` | investigations | those of one owner, the most recent ones |
| `-a collection.`, `--result` | audit | a family of actions (ending with a dot), one result |
| `-m`, `--method`, `--state`, `--needs-key` | plugins | one module, method or state, those needing an API key |

When a filter matches nothing, the command says so instead of "no data yet".

**CSV.** The header holds the column keys (`entity,type,value…`), stable for scripts. A cell
starting with `=`, `+`, `-`, `@` or a control character is prefixed with an apostrophe, so a
spreadsheet shows it as text and never runs it as a formula: collected values are untrusted.

Data goes to **stdout** and messages go to **stderr**, so `veltrix --json observations list 1 | jq`
always receives valid JSON. In JSON mode, errors are also JSON, on stderr:
`{"error": "...", "hint": "..."}`.

## Investigations and scope

Each investigation records its authorized scope:

- an **owner**, the person accountable for it;
- a **purpose** of at least 10 characters;
- **targets**;
- an **expiry date**, at most one year ahead;
- the **methods**.

Two methods exist:

| Method | What it does | Authorized |
|---|---|---|
| `passive` | Queries third-party public sources (DNS, RDAP, Certificate Transparency). The targets' own servers are never contacted, except through the DNS. | always |
| `direct` | Ordinary requests to the targets, as any visitor makes them: one HTTPS request for the home page, one TLS handshake on port 443. | only with `--allow-direct` |

There is no scanning, brute force or exploitation method in VELTRIX. The methods are stored with
the scope, shown by `investigation show`, written to the audit trail and printed in reports.

```sh
veltrix investigation create \
  --name "Example audit" \
  --purpose "Engagement ENG-2026-014, written authorization" \
  --target domain:example.org --target '*.example.net' --target 203.0.113.0/24 \
  --expires 30d

veltrix investigation create --name "Web audit" \
  --purpose "Engagement ENG-2026-015, written authorization" \
  --target example.org --expires 7d --allow-direct
```

- **Target types.** `domain` (a wildcard like `*.example.org` covers subdomains), `ip`, `cidr`,
  `email`, `url` and `username`.
- **Refused targets.** Private, loopback, link-local, multicast and reserved addresses;
  internal names (`.local`, `.internal`, `.corp`…); ranges wider than `/16` (IPv4) or `/32`
  (IPv6); URLs carrying credentials.
- **Status.** An investigation is `active`, `closed` or `expired`. Only an active one
  authorizes collection.
- **References.** They are never reused. After `INV-0001` is deleted, the next investigation is
  `INV-0002`, so the audit trail never mixes two investigations.
- **Deletion.** `delete` removes the scope, the runs and the observations. It asks for
  confirmation in a terminal and requires `--yes` in scripts.

### Changing the scope

A mission rarely keeps its first scope: the client adds a domain, removes a range, extends the
end date. Each change needs a **reason** of at least 10 characters (`-r`): an amendment, a ticket,
an email from the client.

```sh
veltrix investigation scope add 1 -t www.example.org -r "Amendment 1 of engagement ENG-2026-014"
veltrix investigation scope remove 1 -t 203.0.113.0/24 -r "Range withdrawn by the client"
veltrix investigation scope allow-direct 1 -r "Written agreement of the client, ticket SEC-7"
veltrix investigation scope passive-only 1 -r "End of the test window"
veltrix investigation extend 1 -e 30d -r "Engagement extended until the end of January"
veltrix investigation scope history 1
```

- **History.** Every change is kept, oldest first, with its date, system user and reason, and
  is never rewritten. `investigation show` and every report print it. Investigations created
  before 0.17.0 get their creation as the first entry, taken from their stored scope.
- **Rules.** A closed investigation never changes. An expired one must be extended first.
  `extend` counts the new end from now; it must come after the current end and within one year.
  An end date is never moved earlier: close the investigation instead. A scope keeps one target
  at least and 200 at most.
- **Removed targets.** No new collection can touch them. What was already collected stays, and
  shows as out of scope in the entities and reports.
- **Audit.** Each change writes an event with counts and kinds only; the target values and the
  reason stay in the history.

## Collection

```sh
veltrix collect INV-0001                         # every concrete target of the scope
veltrix collect INV-0001 -t www.example.net      # one target, covered by *.example.net
veltrix collect INV-0001 -m email                # only the plugins of one module
veltrix -v collect INV-0001 -p dns-records       # one plugin, with progress
veltrix collect INV-0002 -m technology           # direct: needs a scope created with --allow-direct
veltrix collect INV-0001 --preset discreet       # a preset: no lookup service receives the targets
veltrix collect INV-0001 -j 8                    # eight runs at the same time (default 4)
veltrix collect INV-0001 --skip-recent 2h        # resume: skip what succeeded in the last 2 hours
```

1. **The investigation must be active.**
2. **Each target must be inside its scope.**
   - Without `--target`, the command uses every concrete target of the scope.
   - Wildcards (`*.example.net`) and ranges (`203.0.113.0/24`) authorize names and addresses
     but are not collected themselves, so nothing is enumerated or scanned. Give a concrete
     name or address inside them with `--target`.
   - Every refusal is written to the audit trail with a reason code (`outside_scope`,
     `not_collectable`, `inactive`), never with the refused value.
3. **The scope's methods decide which plugins may run.**
   - In a passive scope, direct plugins are skipped (the command says which). Naming one with
     `--plugin` is refused, and the refusal is audited with the reason `method`.
   - The method is enforced on every network call, whatever the plugin's code does: a passive
     plugin may not reach any host of the scope, it has no page fetching and no TLS client; a
     direct plugin may reach hosts of the scope only. A redirect to another host is not
     followed: it is returned as it is, and `web-tech` records it.
   - Each observation stores the method of its plugin, not the one the plugin claims.
4. **Each enabled plugin that supports the target type runs once per target.**
   - A failing plugin does not stop the others. The failure is stored on its run, visible in
     `runs list`.
   - The command then exits with code **8**.
5. **Plugin output is treated as untrusted** and checked before it is stored:
   - the type and source name must be valid;
   - terminal escape sequences and control characters are removed;
   - values are cut to 4,000 characters, at most 500 observations are kept per run;
   - a source URL is kept only if it uses `https`, and a confidence only if it lies between 0
     and 1.
6. **An observation seen again is not duplicated.** Its `last_seen_at` and `valid_until` move.
7. **One audit event per collection** records the number of runs planned and done, failures and
   observations, the plugins, the methods, the target kinds and the preset, without the target
   values. Its result is `success`, `partial` (some runs failed) or `interrupted`.
8. **Plugins run side by side**, `--jobs` at a time (4 by default, 16 at most, 1 for one after
   the other):
   - one plugin is a chain: its targets run one after the other, so two runs of one plugin never
     overlap and its own pacing holds;
   - files are analysed first, one at a time;
   - only the main thread writes to the database; each run is stored as soon as it ends, and the
     report lists the runs in the planned order, whatever ended first.
9. **Each plugin has a time budget** (5 minutes by default, 15 for `username-sites`, 30 at
   most). Once it is used up, the plugin's next network call fails at once, so it ends quickly
   with what it has and its run is marked failed. A plugin computing without any network call is
   not stopped by it.
10. **Ctrl+C stops the collection cleanly.** The running plugins fail at their next network call,
    the finished runs are kept and sealed (not timestamped), the audit event says `interrupted`,
    and the command exits with code 130. `--skip-recent 1h` then skips every pair (plugin,
    target) that succeeded in the last hour: a duration (`30m`, `2h`, `1d`) or a date.

### Presets

A preset is a named choice of modules and plugins, so that you do not repeat `-m` and `-p` on
every collection.

| Preset | Runs |
|---|---|
| `infrastructure` | modules domain, ip, email and technology (direct plugins only if the scope allows them) |
| `threat` | module threat (public lists, GreyNoise, URLhaus, ThreatFox, OTX, VirusTotal) and Shodan InternetDB |
| `identity` | modules people and social |
| `files` | modules image, geo and document: the files added to the investigation |
| `quick` | `dns-records`, `rdap-domain`, `rdap-ip`, `reverse-dns`, `email-auth`: fast, no API key |
| `discreet` | DNS, the registries (RDAP), threat lists compared locally, offline file analysis: **no lookup service receives the targets** (no crt.sh, GreyNoise, Shodan, abuse.ch, OTX, VirusTotal or account platforms) |

```sh
veltrix presets list
veltrix presets show threat                      # the installed plugins it selects
veltrix presets set mail -m email -p dns-records -d "Mail configuration"
veltrix collect INV-0001 --preset mail
veltrix presets remove mail
```

- A preset **narrows** a collection, it never widens it: targets stay inside the scope, and a
  direct plugin in a preset is skipped on a passive scope instead of refusing the collection.
- `-t`, `-m` and `-p` still apply on top of a preset.
- Your presets are kept in the active configuration profile. They cannot take the name of a
  built-in preset, and a module or plugin that does not exist is refused, when the preset is
  saved and again when it is used (a plugin removed since then).
- Plugins of a preset that need a missing secret are skipped and named, as without a preset.

### Built-in plugins

| Plugin | Module | Method | Targets | What it records |
|---|---|---|---|---|
| `dns-records` | domain | passive | domain | A, AAAA, CNAME, MX, NS, TXT, CAA, SOA records, or `dns.nxdomain` |
| `rdap-domain` | domain | passive | domain | Registrar, creation, expiry, update, statuses, name servers, DNSSEC |
| `ct-subdomains` | domain | passive | domain | Names under the domain and certificate issuers seen in Certificate Transparency logs |
| `reverse-dns` | ip | passive | ip | PTR name |
| `rdap-ip` | ip | passive | ip | Network name, handle, type, range, country, dates, statuses |
| `email-auth` | email | passive | email, domain | MX, SPF and DMARC of the domain; `absent` when there is none |
| `tls-cert` | domain | direct | domain | Certificate on port 443: SHA-256 fingerprint, subject, issuer, validity, key, signature, names (`tls.san`), protocol and cipher, trust (`tls.trust`) |
| `image-meta` | image | local | file (images) | Format, dimensions, camera, lens, software, date taken, author, copyright, description from EXIF; a perceptual hash (`image.dhash`) |
| `image-gps` | geo | local | file (images) | GPS position written in the EXIF metadata (`geo.coordinates`, altitude, GPS date) |
| `document-meta` | document | local | file (PDF, DOCX, XLSX, PPTX) | Format, pages, encryption, title, author, last modified by, software, dates, company, revision; Office macros present or not |
| `threat-feeds` | threat | passive | ip, domain, url | Whether the target is on each public list (`threat.listed`, `threat.not_listed`), with what the list says (malware, network, phishing URLs); `threat.unchecked` for a list that could not be read |
| `greynoise` | threat | passive | ip | Whether GreyNoise sensors saw the address scanning (`greynoise.noise`), its classification, its name, a common business service (`greynoise.riot`) |
| `internetdb` | ip | passive | ip | Open ports, names, products (CPE), tags and reported vulnerabilities Shodan saw (`internetdb.*`), or `internetdb.no_data` |
| `urlhaus` | threat | passive | ip, domain, url | Malware URLs reported to abuse.ch URLhaus on the host, or the URL itself (`urlhaus.malware_url`, status, threat, tags), other blocklists listing it (`urlhaus.blocklist`), files downloaded from a URL (`urlhaus.payload`), or `urlhaus.not_listed`. Needs `abusech_auth_key` |
| `threatfox` | threat | passive | ip, domain, url | Indicators of compromise reported to abuse.ch ThreatFox (`threatfox.ioc`, with the malware family, threat type and reporter confidence), the families (`threatfox.malware`), or `threatfox.not_listed`. Needs `abusech_auth_key` |
| `otx` | threat | passive | ip, domain, url | AlienVault OTX community reports citing the target (`otx.pulse`: name, link, TLP, adversary, tags; at most 50), the malware families and ATT&CK techniques they cite (`otx.malware`, `otx.attack`, the 25 most cited, with the number of pulses), whether OTX holds the indicator for benign (`otx.benign`), or `otx.not_listed`. Needs `otx_api_key` |
| `virustotal` | threat | passive | ip, domain, url | Engine verdicts at VirusTotal's last analysis (`virustotal.detections`: malicious, suspicious, harmless, undetected, link to the page), each flagging engine (`virustotal.engine`), vendor categories (`virustotal.category`), community score (`virustotal.reputation`), or `virustotal.not_found`. Lookups only. Needs `virustotal_api_key` |
| `username-presence` | people | passive | username | An account with this name on GitHub, GitLab, Hacker News, Keybase, Docker Hub, Codeberg, mastodon.social, Bluesky (bsky.social), Lichess and Chess.com (`account.found`: profile URL, name as written, creation date, type, closed or not indexed), or none (`account.not_found`); `account.unchecked` for a platform that did not answer clearly |
| `username-sites` | people | passive | username | An account with this name on some 550 sites, from their public profile pages with the rules of the Sherlock project (`account.found`: profile URL, site, rule that matched, confidence "low"), and one `account.search` summary: sites asked, found, absent, unclear (with the reasons) and unreliable rules |
| `identity-links` | social | passive | username | Links declared on the accounts of a username: GitHub website, X account and social accounts, Codeberg website, mastodon.social profile fields, Keybase proofs. `social.profile_link` for a profile on a known platform (lower-cased, as `username-presence` writes it), `social.link` for any other page, with how it was verified (`declared`, `rel=me`, `keybase proof`) and every platform declaring it; `social.no_link`, `social.unchecked` |
| `web-tech` | technology | direct | domain | Status and title of the home page, technologies (`web.technology`), protective headers present or absent (`web.security_header`), cookie names and attributes (`web.cookie`), a redirect it did not follow (`web.redirect`) |

- **DNS** goes through the system resolver configuration. No mail server is contacted: there
  is no SMTP probing.
- **RDAP** servers are found through the official IANA bootstrap files
  (`https://data.iana.org/rdap/`). Each plugin caches these files for 24 hours in its own
  private directory.
- **Certificate Transparency** is read through the public service `https://crt.sh/`. Nothing
  is sent to the target. A name found in a certificate was certified once: it may no longer
  exist or resolve, so its confidence is "medium". E-mail addresses, IPs and names outside the
  domain are dropped; at most 2,000 names are kept (`ct.truncated` says when more were found).
  crt.sh is free and often overloaded: an HTTP 404, 502 or 503 is stored as a failed run, to
  retry later.
- **Personal data.** RDAP contact entities (registrants, administrative and technical contacts)
  are **not kept**: they can be personal data and are not needed to describe a domain or a
  network. The registrar, an organization, is kept.
- **Analyst data.** The address of your DNS resolver is not stored in the observations either:
  it describes the analyst, not the target.
- **Web technologies** are suggested by signals: a header (`server: nginx/1.25.3`, confidence
  "medium": servers can hide or fake it), the page's generator tag ("medium"), a cookie name or a
  pattern in the page source ("low"). Each detection keeps its signal and its reason. One
  observation per technology: the most reliable signal wins. Only the first 500 KB of the page
  are read; nothing in it is executed.
- **Protective headers.** HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy and Cross-Origin-Opener-Policy are recorded as present (with their value) or
  absent. This describes one response, not the whole site.
- **Cookies.** Their names and attributes (Secure, HttpOnly, SameSite) are kept; their values are
  never kept, since they can be session secrets. In the stored evidence they are replaced by
  `<redacted>`, and the hash of the original response is kept.
- **TLS.** The handshake requires TLS 1.2 at least and sends nothing after it. Trust is decided by
  this computer's certificate store ("medium": another store may decide differently). An
  untrusted certificate is still read, without trusting it, to record why it was rejected.

- **Threat lists** (`threat-feeds`) are downloaded whole and searched on this computer: **the
  target is never sent** to their maintainers. Each list is kept for an hour in the plugin's
  private directory (Spamhaus asks not to download DROP more than once an hour) and checked by
  its hash before reuse; a list read from that copy is stored as evidence again for each run,
  with the time it was downloaded. The lists are:
  - Tor exit relays, `https://check.torproject.org/torbulkexitlist` (IP);
  - abuse.ch Feodo Tracker botnet C2, `https://feodotracker.abuse.ch/downloads/ipblocklist.json`
    (IP, with the malware family and status);
  - Spamhaus DROP, `https://www.spamhaus.org/drop/drop_v4.json` and `drop_v6.json` (IP inside a
    listed network);
  - OpenPhish community feed, `https://openphish.com/feed.txt` (domain: phishing URLs on it or
    its subdomains; URL: exact match, then same host).

  A listing is a fact about the list at its download time, with confidence "medium" and a reason
  that says what it does **not** prove: a Tor exit carries anyone's traffic, a C2 server is often
  a compromised or rented machine, DROP covers whole networks, phishing pages are often put on
  compromised sites. Absence is recorded too (`threat.not_listed`), and proves nothing. Listings
  are valid 24 hours: collect again for a later answer. Check the terms of each list before
  commercial use.
- **GreyNoise** and **Shodan InternetDB** are free services queried **with the address**: the
  address is sent to them (disable the plugin with `veltrix plugins disable` when that is not
  acceptable). GreyNoise's community API has a daily limit; its classification describes the
  scanning its sensors saw, not the owner. InternetDB reports what Shodan's own scans found, at a
  time it does not give: VELTRIX never connects to the address. Its vulnerabilities are inferred
  from banners, never tested, with confidence "low". Names it gives become `hostname_seen`
  relations, its vulnerabilities `reported_vulnerability` relations.
- **URLhaus and ThreatFox** (abuse.ch) need a free key, created at `https://auth.abuse.ch/` and
  stored with `veltrix config secret set abusech_auth_key` (or `VELTRIX_SECRET_ABUSECH_AUTH_KEY`).
  The key is sent in the `Auth-Key` header only: it is never kept in evidence, observations or
  logs. The host, IP or URL is sent to abuse.ch. Without the key, both plugins are skipped and
  `collect` says so; asking for one with `-p` stops with a configuration error (exit code 3). A
  refused key fails the run with "abuse.ch refused the key". ThreatFox searches by substring:
  only indicators that are really the target (the IP, `IP:port`, the domain, a URL on the domain
  or a subdomain, the exact URL) are kept. Two targets reported for the same malware family give
  an inferred `shares_malware_family` relation, with confidence "low": a family is used by many
  unrelated operators.
- **AlienVault OTX** needs a free key (`otx_api_key`, created in the OTX settings), sent in the
  `X-OTX-API-KEY` header. A pulse is a report any OTX member can publish, of varying quality and
  age: every pulse, family and technique has confidence "low". When OTX itself marks the
  indicator as known or benign (a popular domain, a public resolver), its pulses are kept but
  their families and techniques are not turned into findings, since such indicators are often
  listed in bulk. OTX answers indicator lookups whatever the key: a wrong key is only detected by
  `veltrix plugins check`, which asks the account page. Evidence keeps the pulse fields used, not
  their authors or descriptions.
- **VirusTotal** needs a key (`virustotal_api_key`), sent in the `x-apikey` header. Only lookups:
  a URL VirusTotal never saw is reported as `virustotal.not_found`, never submitted (a submission
  would share it with every VirusTotal user and make the scanners visit it). The free public API
  allows 4 requests a minute and is for non-commercial use: requests to VirusTotal are spaced 15
  seconds apart. One or two detections among many engines are often false positives, and a clean
  result does not mean safe. Evidence keeps the verdicts, categories and flagging engines; the
  WHOIS text and certificates are dropped.
- A request carrying a key never follows a redirect, so the key cannot be sent to another host.
- **Usernames** (`username-presence`) are looked up through each platform's own public JSON API,
  never by fetching profile pages, and only on the platforms whose rules allow the name (`john.doe`
  is not asked on GitHub, which forbids dots). The name is sent to these platforms. An account
  found is an observed fact about the platform, with confidence "medium" and a reason saying what
  it does **not** prove: unrelated people share usernames, accounts are renamed or impersonated.
  No inferred relation is drawn between accounts: they share the name by construction. **Data
  minimization**: only the profile URL, the name as written, the creation date and the type are
  kept; the stored evidence is reduced to these fields (names, biographies, avatars, locations,
  e-mail addresses and follower counts are removed before storage, the hash of the original is
  kept), and an answer from an unexpected host is not stored. A Mastodon account that asks not to
  be indexed is marked so. Results are valid 7 days. A username target must be in the scope of an
  investigation, like any target: look up people only within an authorized, documented purpose.
- **Usernames on many sites** (`username-sites`) use the site rules of the
  [Sherlock project](https://github.com/sherlock-project/sherlock) (MIT licence), bundled with the
  CLI at a pinned commit and checked by their SHA-256 when loaded. The rules are treated as
  untrusted data: a rule that is not a plain HTTPS GET, has an invalid name pattern or misses its
  error message is set aside and counted, and sites already covered by `username-presence` are
  not asked twice. Sites marked as adult content are never asked. For each site whose rule
  accepts the name:
  - **Detection**, as Sherlock: an error code, an error message in the page, or a redirect
    (redirects are then not followed).
  - **Checking the rule first.** Before a result is believed, the rule is tried on the account it
    gives as existing and on a name made up at random. A rule that misses the first or finds the
    second is **unreliable** today: its result is not reported. These checks are kept 7 days in
    the plugin's private cache, then made again.
  - **Unclear, never absent**, when the answer is a bot protection page (Cloudflare, AWS WAF,
    DataDome, PerimeterX, Imperva), a rate limit (429), a refusal (403 not in the rule), a server
    error or a network failure.
  - **Parallel**: 16 sites at a time, one request a second at most per site. A first run on a
    name takes about two minutes (three requests per site), the next ones about one.
  - **Minimization**: profile pages are personal data. Neither the observations nor the evidence
    keep them: the evidence of each answer keeps its address, status, headers (cookie values
    removed) and the hash of the original. Only the found accounts become observations, with
    confidence "low": a page rule is weaker than an API, and the account is a lead to open and
    check by hand.
  - **Honest User-Agent**: requests carry `network.user_agent`, never a browser's. Some sites
    block such clients: they come out unclear (about one site in five in a run on 2026-12-23).
  - Maintainers update the list with `scripts/update_sherlock_sites.py COMMIT`, which downloads
    that exact commit, validates it and shows the differences before writing anything.
- **Declared links** (`identity-links`) come from the same public JSON APIs. **No post is ever
  collected**: reading what a person publishes would move from identity correlation to
  surveillance. A **declared** link is the holder's own statement, with confidence "medium". A
  **verified** one has confidence "high": Mastodon checked that the linked page links back
  (rel=me), or Keybase holds a valid signed proof (stale proofs are left out). Either way it shows
  that one holder controlled both ends at that time, never who the holder is. A link declared on
  several platforms is one observation, which keeps the strongest verification and lists every
  platform. Pages of the platforms themselves (`github.com/about`, `x.com/intent`…) are not taken
  for accounts. Only http(s) links are kept: a Mastodon field without a link (pronouns, a place)
  is dropped, from the observations and from the stored evidence, which keeps the link fields
  only.
- **Leads between usernames.** When an account of one username links to a profile that another
  username holds, an inferred `links_to_account_of` relation is drawn (confidence "low"); two
  usernames linking to the same page give `shares_declared_link`. Both are leads to verify.
- **Local plugins** read only files added with `veltrix file add`, and only those read files:
  they get no network client and no secret. See [Files](#files).

Only `urlhaus` and `threatfox` need a key (one free abuse.ch key for both).

### Observations

Each observation is an **observed fact**. It is never an inference, and in JSON it carries
`"kind": "observed_fact"`. It has the following fields:

| Field | Content |
|---|---|
| entity | the target, e.g. `domain:example.org` |
| `type` | e.g. `dns.mx`, `rdap.registrar`, `email.dmarc` |
| `value` | the observed value |
| `source`, `source_url` | where it was read; `source_url` is the RDAP URL |
| plugin | the plugin that produced it |
| method | `passive` or `direct`, from the plugin's declaration enforced by the CLI |
| `confidence`, `confidence_reason` | a coarse level with its reason |
| verification | `unverified` |
| `first_seen_at`, `last_seen_at` | when it was first and last seen |
| `valid_until` | from the DNS TTL; seven days for RDAP |

The confidence is a coarse level, never a certainty: high is 0.9, medium 0.6, low 0.3. For
example, a DNS answer is "high", with the reason that answers can differ between resolvers and
over time. An *absence* of SPF or DMARC is "medium", because it can be transient.

## Entities and relations

```sh
veltrix entities list INV-0001
veltrix relations list INV-0001 --kind inferred
veltrix relations list INV-0001 --dot | dot -Tsvg > graph.svg   # with Graphviz installed
```

The graph is **computed from the stored observations each time**. Nothing new is collected and
nothing extra is stored, so it always matches the observed facts.

- **Entities.**
  - The concrete targets of the scope have the origin `target`.
  - What their observations point to has the origin `observed`: IP addresses, name servers,
    mail servers, subdomains, networks, registrars, certificate issuers.
  - `in_scope` says whether a domain, IP or address is inside the authorized scope. A related
    entity is **not** in scope just because a target points to it: collect on it only after
    adding it to a scope.
- **Observed relations** restate one or more observations and keep them as evidence:

  | Observation | Relation |
  |---|---|
  | `dns.a`, `dns.aaaa` | `resolves_to` |
  | `dns.cname` | `alias_of` |
  | `dns.mx`, `email.mx` | `mail_server` (the null MX `0 .` gives none) |
  | `dns.ns`, `rdap.nameserver` | `name_server` |
  | `dns.ptr` | `reverse_name` |
  | `ct.subdomain` | `has_subdomain` |
  | `rdap.network_name` | `in_network` |
  | `rdap.registrar` | `registered_with` |
  | `ct.issuer` | `certified_by` |

- **Inferred relations** are calculated from two observed relations that share a resource:
  `shares_ip`, `shares_name_server`, `shares_mail_server`, `shares_network`.
  - Their confidence is always low (0.3).
  - Their reason says what they do **not** prove: shared hosting, DNS and mail providers serve
    many unrelated customers.
  - A resource shared by more than 50 entities gives no inferred relation, because it says
    nothing about any pair of them.
- **No hypothesis is generated automatically.** Interpreting the graph is the analyst's work.

## Evidence

```sh
veltrix evidence list INV-0001
veltrix evidence show EV-000013                # metadata only
veltrix evidence export EV-000013 -f rdap.json # content, after checking its hash
veltrix evidence verify INV-0001               # exit code 7 if a file is missing or modified
```

During `collect`, the HTTP, DNS and TLS clients given to each plugin are wrapped by recorders. Every
response the plugin receives is kept as **evidence**, failed ones included (a crt.sh 404 page is
evidence that the source failed):

- **Storage.** One file per content, named by its SHA-256, in the `evidence` folder of the data
  directory (folders 0700, files 0600). Identical contents share one file.
- **Metadata.** Number (`EV-000001`, never given twice), plugin, run, URL or DNS query, HTTP
  status, media type, size, retrieval time.
- **DNS answers** are kept in a readable text form: query, result (`answer`, `nodata`,
  `nxdomain`), TTL and records. The resolver used is not written down.
- **Pages** fetched by a direct plugin are kept as `message/http`: status, final URL, headers and
  body. Cookie values are replaced by `<redacted>` (names and attributes stay), so the evidence
  is marked `redacted` when the page set cookies.
- **TLS certificates** are kept in DER (`application/pkix-cert`), with the locator
  `tls://host:443`. The SHA-256 of the evidence is the certificate's own fingerprint, the value
  of the `tls.certificate` observation.
- **Links.** An observation read from an HTTP document is linked to that response (same URL).
  Otherwise, the evidence of an observation is the set of responses of the run that produced it.
- **Redaction.** A plugin may remove data it must not keep before storage. The RDAP plugins
  remove contact entities (registrants, administrative, technical and abuse contacts): only the
  registrar stays, as in the observations. The evidence is then marked `redacted`: `sha256` is
  the hash of the stored content and `original_sha256` the hash of what the source sent.
- **Limits.** At most 50 responses and 30 MB per run; beyond that, responses are not kept and a
  warning is logged.
- **Turning it off.** `veltrix config set store_evidence false`.
- **Deletion.** Deleting an investigation removes its evidence, and the files no other
  investigation uses.
- **Audit.** `evidence.export` and `evidence.verify` write an audit event.

### Seals

```sh
veltrix evidence seals INV-0001                  # S-0001 after each collection that stored evidence
veltrix evidence seal INV-0001                   # seal now
veltrix evidence verify INV-0001                 # files and seals; exit code 7 on any failure
veltrix evidence seal-export S-0001 -f seal.json # manifest, signature and public key
veltrix evidence seal-check seal.json            # on any machine with VELTRIX
veltrix evidence key                             # the public key and its fingerprint, to publish
```

A **seal** lists every piece of evidence of an investigation (number, kind, source, retrieval
time, hashes) in a canonical JSON manifest (sorted keys, no spaces, UTF-8), signs it with an
**Ed25519** key and chains it to the previous seal of the investigation (`previous_sha256`).

- **When.** `collect` seals at the end when evidence changed; `evidence seal` seals on request.
- **The key** is created with the first seal, in the `keys` folder of the data directory
  (folder 0700, file 0600). Publish its fingerprint (`evidence key`) so that others can tell your
  seals from anyone else's.
- **Checks** in `evidence verify`, for each seal: the manifest still matches its hash
  (`altered`), it was signed by the local key (`unknown_key`), the signature is valid
  (`bad_signature`), the previous seal is there and unchanged (`broken_chain`), and every listed
  piece of evidence still has the same hash (`evidence_changed`).
- **Elsewhere.** The exported file holds no private data beyond the manifest: no private key, no
  content. `seal-check` checks its hash and signature with the embedded public key. The signature
  is plain Ed25519 over the manifest bytes, so standard tools can check it too, for example
  `openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in manifest.json -sigfile sig.bin`.
- **What it does not prove.** The time of a seal is the local clock's: whoever holds the key could
  have sealed at another time. A seal shows the evidence did not change *after* sealing, as
  attested by that key; it does not show when the evidence was received. For a time attested by
  a third party, timestamp the seal (below).
- **The private key is not encrypted.** It is protected by file permissions: protect the data
  directory. If it is lost, existing seals can no longer be checked locally (`unknown_key`); their
  exported files stay checkable.
- **Audit.** `evidence.seal` and `evidence.seal_export` write an audit event.

### Timestamps

```
veltrix evidence timestamp S-0001 --tsa https://freetsa.org/tsr
veltrix evidence tsa trust cacert.pem          # the authority's root, after checking its fingerprint
veltrix evidence verify INV-0001               # files, seals and timestamps
veltrix config set tsa_url https://freetsa.org/tsr   # from now on, collect timestamps each new seal
```

An RFC 3161 **timestamp authority** (TSA) signs a token saying "this hash existed at this time".
VELTRIX has the **manifest** of a seal timestamped: since the manifest lists every hash of the
evidence, the token attests that all that evidence existed at the authority's time.

- **What is sent.** The SHA-256 of the manifest and a random nonce, by HTTPS POST to a public
  address (no redirect followed). Nothing else: the authority learns your address and the time,
  not the investigation.
- **When.** On request with `evidence timestamp`, or after each `collect` that made a new seal when
  `tsa_url` is set. A failing authority gives a warning: the collection itself does not fail. A
  seal can carry several timestamps, from different authorities.
- **Trust is explicit.** A token is only as good as its authority. Public authorities often chain
  to their own root, which no system store holds, so VELTRIX trusts **only the roots you add**
  with `evidence tsa trust`. Before that, compare the root's fingerprint with the one the authority
  publishes: `tsa trust` prints the SHA-256 of the certificate and of the file, since some
  authorities (FreeTSA, for one) publish the hash of the file. Trusted roots are kept owner-only in
  the `tsa-roots` folder of the data directory; a file whose content no longer matches its name is
  ignored.
- **Statuses.** `valid`: the token covers this manifest, its signature and chain verify up to a
  root you trust, at the authority's time. `untrusted`: the token is consistent, but only with the
  root it carries itself; its fingerprint is shown. `invalid`: another manifest, an altered token, or
  a chain that does not verify. `evidence verify` and `seal-check` exit with code 7 unless every
  timestamp is `valid`.
- **Requests are checked too.** The answer must carry the request's nonce and cover the manifest,
  or it is refused and nothing is stored.
- **Export.** `seal-export` includes the tokens; `seal-check` checks them with the roots trusted on
  the machine that checks.
- **Reports** list the timestamps with the status checked when the report was generated.
- **Audit.** `evidence.timestamp`, `evidence.tsa_trust` and `evidence.tsa_untrust`.

## Files

```
veltrix file add photo.jpg -i INV-0001      # EV-000001 added: photo.jpg (JPEG, 1.0 KB)
veltrix file add rapport.pdf                # into the investigation selected with `use`
veltrix file list INV-0001
veltrix collect INV-0001 -m image -m geo -m document
veltrix collect INV-0001 -t file:c4156cb26ba7   # one file, by 8+ characters of its SHA-256
```

- **What is accepted.** A regular file of 50 MB at most, whose **content** is a JPEG, PNG, TIFF,
  WebP or GIF image, a PDF, or a DOCX, XLSX or PPTX document. The name and the extension are not
  trusted: a text file named `photo.jpg` is refused. An empty file, a folder, or a file already in
  the investigation is refused too.
- **How it is kept.** As a piece of evidence of kind `file`, named by its SHA-256, readable by you
  only. It is therefore verified by `evidence verify` and included in the next seal. Only the file
  name is kept, not the folder it came from; the audit event (`file.add`) keeps the type, size and
  hash, not the name.
- **Files are not scope targets.** A scope lists what may be collected on; a file is material the
  analyst brings. `investigation create -t file:...` is refused.
- **How it is analysed.** `collect` runs the local plugins on the files whose type they read,
  after checking the hash of the stored file: a file modified on disk is not analysed and the run
  fails. The parsers (Pillow, pypdf, defusedxml) run in a **separate process** started for the
  purpose, which shares nothing with the CLI, with limits: 1 GB of memory, 30 s of CPU, 45 s in
  all, no right to write files. An image of more than 60 million pixels is refused before it is
  decoded; in Office documents only `docProps/core.xml` and `docProps/app.xml` are read, after a
  size and compression check, and XML entities are refused. Nothing in a file is executed: no
  macro, link or embedded object is opened.
- **What the results mean.** Metadata is written by the device or the software, and **anyone can
  edit or remove it**: it is recorded with a "medium" confidence. A GPS position is where the
  device was, not necessarily the subject. Facts computed from the content (format, size, pages,
  perceptual hash) are "high".
- **Relations.** A file points to the people (`authored_by`, `modified_by`), software
  (`made_with`), camera model (`taken_with`), company (`attributed_to`) and place (`located_at`)
  named in its metadata. Two files naming the same author, company, camera model or position give
  an **inferred** relation (`shares_author`, `shares_organization`, `shares_camera_model`,
  `shares_location`) with a low confidence: names are not unique and metadata is copied from
  templates.

## Notes and hypotheses

```sh
veltrix note add INV-0001 -m "Scope confirmed by the client on 2026-12-20"
veltrix hypothesis add INV-0001 -m "Both domains have one operator" --about domain:example.org
veltrix hypothesis set H-0001 --status supported --reason "Same registrar and name servers (EV-000006)"
veltrix hypothesis list INV-0001 --status open
```

- A **note** records context, a decision or a lead (`N-0001`).
- A **hypothesis** is a possible explanation to test (`H-0001`). Its status is `open`,
  `supported` or `refuted`; `supported` and `refuted` need a reason, which should cite the
  evidence.
- A supported hypothesis **stays a hypothesis**. It never becomes an observed fact, and nothing in
  the observations or the graph changes.
- In JSON, they are labelled `analyst_note` and `analyst_hypothesis`.
- The audit trail records each addition, status change and removal, with the number but never
  the text.

## Reports

```sh
veltrix report INV-0001 -f report.html          # HTML (default)
veltrix report INV-0001 -F md -f report.md      # Markdown
veltrix report INV-0001 -F json | jq .summary   # JSON on stdout
veltrix report INV-0001 -F stix --tlp green -f bundle.json   # STIX 2.1, TLP:GREEN
```

A report holds only stored data:

- the investigation and its scope;
- the history of that scope, with the reason of each change;
- a summary with the counts;
- every collection run, failures included;
- the observed facts, grouped by entity, with source and confidence;
- the entities;
- the observed relations, then the inferred ones in a separate section headed "to verify";
- the hypotheses, in a section headed "analyst assessments, not facts", then the notes;
- the evidence, with the full SHA-256 of each response;
- the limitations of the collection.

Safety of the files:

- **HTML** is a single self-contained file. Values are escaped by Jinja2, a Content Security
  Policy forbids scripts and external resources, and links do not send a referrer. It is
  readable in dark mode and prints in light mode.
- **Markdown** escapes the characters that could create links, images, HTML or table breaks.
- **Writing.** A file is written atomically with owner-only permissions (0600). An existing
  file is never replaced unless `--force` is given.
- **Audit.** Each report writes a `report.generate` event with the format and the counts.

There is no PDF output: open the HTML report in a browser and print it to PDF.

### STIX 2.1 export

`-F stix` writes a STIX 2.1 bundle, the exchange format of threat intelligence platforms (MISP,
OpenCTI and others). It is built from the same stored data as the reports, with the same file
protections and audit (the TLP level is recorded too).

| VELTRIX | STIX |
|---|---|
| domain, IP, URL and profile, email, username, file | `domain-name`, `ipv4-addr` / `ipv6-addr`, `url`, `email-addr`, `user-account`, `file` (SHA-256) |
| malware family, CVE | `malware` (family), `vulnerability` |
| observed facts on an entity | one `observed-data`, every fact kept in `x_veltrix_facts` (source, URL, method, confidence 0-100 and its reason, dates) |
| evidence | external references of that `observed-data`: EV reference, SHA-256, source URL when it is https |
| observed relation | `relationship` (`resolves_to` becomes `resolves-to`), with its confidence and reason |
| investigation | a `grouping`, attributed to the `VELTRIX OSINT CLI` identity |

- Observable ids are the deterministic ones of the specification: another tool exporting
  `example.org` gives the same `domain-name` id, so platforms merge them.
- Every object carries the TLP 1.0 marking given with `--tlp white|green|amber|red`
  (TLP:AMBER by default).
- **Not exported**: inferred relations, hypotheses and notes (leads and analyst words, not
  facts), the owner and purpose of the investigation, and entities with no STIX equivalent
  (registrars, networks…), counted in the grouping description.
- **No indicators.** A listing in a threat feed is exported as the fact it is, never as an
  `indicator` asserting malice: deciding to block is the receiving analyst's call.
- The bundles are checked in the tests with the reference `stix2` library.

### Network policy

Plugins never open connections themselves. They receive guarded clients.

**HTTP:**

- `https` only, on port 443, without credentials in the URL;
- the host must resolve only to **public** addresses; each redirect is checked again, with 3
  redirects at most;
- responses are limited to 2 MB and bounded by `network.timeout_seconds` (a plugin may ask for
  more for a known large source, 20 MB at most);
- public lists can be kept in the plugin's private directory for a while (a day at most), checked
  by hash before reuse;
- at least one second between two requests to the same host; a wait for one host never holds
  back requests to other hosts made in parallel;
- a **GET** that meets a dropped connection or a `429`, `502`, `503` or `504` answer is asked
  again, `network.retries` times (2 by default, 5 at most), after 1 s, then 2 s, 4 s… or the wait
  that `Retry-After` gives; an answer asking to wait more than 20 s is kept as it is. A timeout
  is never retried (the source is slow, not down), and a POST is never sent twice;
- a page of a third-party source (a profile page) may be read by any plugin, never a page of a
  target; only its first bytes are read, and only `Accept-Language`, `X-Requested-With`,
  `Referer` and `Sec-Fetch-Mode` may be added to the request;
- proxy settings from the environment are ignored;
- the User-Agent is `network.user_agent`.

**DNS:** the system resolver, with the same timeout.

**TLS** (direct plugins only): the host is resolved once, every address must be public, and the
connection goes to that very address on port 443. One handshake, TLS 1.2 or later, then it closes.

**Methods:** on top of these rules, each plugin's clients are bound to its method and to the scope
(see [Collection](#collection)).

> **Limitations:**
>
> - The address check happens before each request, but the HTTP library resolves the name
>   again, so DNS rebinding is reduced but not fully excluded.
> - Plugins run in-process with your rights. Install only plugins you trust.

## Audit trail

The following actions write an append-only event to the local database:

- each creation, closure and deletion of an investigation;
- each change of a scope: targets added or removed, end extended, direct contact allowed or
  withdrawn;
- each collection;
- each refused collection;
- each generated report;
- each evidence export and verification;
- each note or hypothesis added, changed or removed.

An event holds the time, system user, action, reference, result and details. The details keep
counts and kinds, never target values, so the trail can be shared without revealing the scope.

## Configuration

The configuration file is YAML, created by `veltrix config init`:

- Linux: `~/.config/veltrix/config.yaml`
- macOS: `~/Library/Application Support/veltrix/config.yaml`
- Windows: `%LOCALAPPDATA%\veltrix\config.yaml`

It is written **owner-only (0600)** inside an owner-only directory (0700). `veltrix doctor`
fails if the file holds secrets and other users can read it.

| Key | Values | Default |
|---|---|---|
| `output` | `table`, `json` | `table` |
| `language` | `auto`, `en`, `fr` | `auto` |
| `color` | `auto`, `always`, `never` | `auto` |
| `log_level` | `debug`, `info`, `warning`, `error` | `warning` |
| `database_url` | `sqlite:///…` or `postgresql://…` (empty to reset) | local SQLite |
| `store_evidence` | `true`, `false` | `true` |
| `tsa_url` | an `https://` timestamp authority (empty to reset) | none |
| `network.timeout_seconds` | 0 to 120 | `10` |
| `network.retries` | 0 to 5 | `2` |
| `network.user_agent` | text | `VELTRIX-OSINT-CLI` |

Environment variables:

| Variable | Effect |
|---|---|
| `VELTRIX_CONFIG` | Path of the configuration file. |
| `VELTRIX_CONFIG_DIR`, `VELTRIX_DATA_DIR` | Configuration and data directories. |
| `VELTRIX_PROFILE` | Active profile. |
| `VELTRIX_LANG` | Language: `en` or `fr`. |
| `VELTRIX_INVESTIGATION` | Default investigation of the commands that take one. |
| `VELTRIX_NO_CONSOLE` | `1` to print the help instead of opening the console. |
| `VELTRIX_OUTPUT`, `VELTRIX_COLOR`, `VELTRIX_LOG_LEVEL`, `VELTRIX_DATABASE_URL` | Override the matching setting. |
| `VELTRIX_SECRET_<NAME>` | Secret `<name>`. It takes precedence over the file and is never written to disk. |

### Secrets

```sh
veltrix config secret set shodan_api_key          # asked without echo, twice
printf '%s' "$KEY" | veltrix config secret set shodan_api_key --stdin
VELTRIX_SECRET_SHODAN_API_KEY=... veltrix ...    # CI: environment only, nothing on disk
veltrix config secret migrate                      # move the secrets of the file into the keyring
veltrix config set secret_store file               # or keyring, or auto (default)
```

- **Where a secret goes.** With `secret_store: auto` (the default), into the **system keyring**
  when a usable one exists (Secret Service on Linux, Keychain on macOS, Credential Locker on
  Windows), otherwise into the configuration file. `keyring` refuses to fall back: it fails with a
  configuration error when there is no usable keyring. `file` always uses the file. `doctor`
  shows which keyring is available.
- **What the file keeps.** For a secret in the keyring, only its name (`keyring_secrets`), so
  that `secret list` can show it without reading it. Entries are named `veltrix-osint` /
  `<profile>/<name>`.
- **Order of reading.** Environment variable, then keyring, then file.

- **Never as an argument.** A secret is never accepted on the command line, because arguments
  show up in the shell history and in the process list.
- **Never printed.** `config show` and `secret list` display `********`.
- **Only to the plugins that ask.** A plugin receives only the secrets it declares in
  `required_configuration`. A plugin whose secret is missing is skipped by `collect`, which
  names it and the missing secret.
- **Sent in a header.** A key sent to an API goes in a request header; the HTTP client refuses
  header values with a line break and headers it sets itself (Host, User-Agent, Content-Type…).
  Requests are never kept: only the answers are, as evidence.
- **Clear text in the file.** Secrets stored in the file are protected by the 0600 permissions,
  not encrypted. Prefer the keyring, or the environment variables on a shared machine.

## Plugins

A plugin is a Python package that declares an entry point in the `veltrix.plugins` group and
subclasses `veltrix_cli.plugins.base.Plugin`. The built-in plugins are declared exactly the same
way.

```toml
[project.entry-points."veltrix.plugins"]
my-plugin = "my_package.plugin:MyPlugin"
```

**Attributes:**

| Attribute | Content |
|---|---|
| `name`, `version`, `description`, `author` | identity of the plugin |
| `module` | one of the 12 domains |
| `supported_targets` | target types it accepts |
| `required_configuration` | secret names it needs |
| `method` | `passive` (default), `direct` (runs only in a scope created with `--allow-direct`) or `local` (reads added files, gets no network client) |
| `media_types` | for a `local` plugin: the file types it reads, e.g. `("application/pdf",)`. A local plugin supports `file` targets only, and only local plugins do; the registry refuses any other combination |

**Methods:**

| Method | Role |
|---|---|
| `validate(target, context)` | refuse a target or configuration it cannot use |
| `execute(target, context)` | return `Observation`s, each with its source, source URL, collection time, confidence, confidence reason and validity |
| `health_check(context)` | tell whether it can work now |
| `redact_evidence(url, body)` | optional: remove data that must not be kept from a raw response before it is stored |

**`PluginContext`** gives the plugin:

- its secrets, and only those it declared;
- the timeout and the User-Agent;
- the guarded `http` and `dns` clients, and `tls` for a direct plugin (during `collect`, bound to
  the plugin's method and the scope, and wrapped so that their responses are kept as evidence);
- a private `cache_dir`;
- for a `file` target only: `file`, the added file (name, sniffed media type, SHA-256 and content,
  hash already checked), and no network client, secret or cache. A local plugin should parse it
  through `run_isolated` (`veltrix_cli.plugins.builtin._isolated`), as the built-in ones do.

A plugin that fails to import, or does not respect the contract, is reported by `plugins list`
and `doctor`; the CLI keeps working. A disabled plugin stays installed but no longer provides its
module.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Unexpected error (run again with `--debug`) |
| 2 | Wrong command line |
| 3 | Invalid configuration |
| 4 | Object not found |
| 5 | Invalid value or refused action (target, scope, setting, missing confirmation) |
| 6 | Database error |
| 7 | `doctor`, `plugins check` or `evidence verify` found a failing check |
| 8 | `collect` ran, but at least one plugin run failed |
| 130 | Interrupted (Ctrl+C) |

## Data

- **Database.** SQLite, in `veltrix.db` in the data directory, for example
  `~/.local/share/veltrix/veltrix.db` on Linux. It is owner-only (0600), and so are the cache
  directories (0700).
- **Schema.** It is migrated automatically on first use, or with `veltrix db upgrade`.
  Revision `0002` adds the runs and the observations; `0003` adds the evidence, the notes and
  hypotheses, and the counters of public numbers.
- **Evidence files.** In the `evidence` folder of the data directory, one file per SHA-256.
- **PostgreSQL.** `postgresql://` URLs are accepted by the configuration, but the PostgreSQL
  driver is not a dependency yet.

## Development

```sh
cd cli
uv sync
uv run pytest --cov=veltrix_cli   # unit and CLI tests, synthetic data, no network
uv run ruff format --check . && uv run ruff check .
uv run mypy src tests             # strict
uv run bandit -c pyproject.toml -r src
```

The tests never touch your own files or the network:

- each command runs against temporary configuration and data directories;
- DNS and HTTP are replaced by in-memory doubles, and the network guard is tested with
  `httpx.MockTransport`;
- the values are reserved examples only: `example.org` and `example.net` (RFC 2606),
  `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` (RFC 5737), `2001:db8::/32` (RFC 3849).

A test also checks that every translatable text has its French version, with the same
placeholders.

## Limitations of this version

- **Collection coverage.** Domains, IPs and email addresses, plus image and document files added
  by the analyst, threat lists, IP reputation, usernames and their declared links. Posts are not
  collected, by design. The people module checks a username through ten APIs and on some 550 sites by
  their profile pages (rules from Sherlock, which can go stale: unreliable ones are set aside, not fixed;
  adult sites and POST-based rules are left out; plugin options such as the number of parallel requests
  cannot be set yet). No search by real name,
  no e-mail to account lookup, no custom Mastodon instances or Bluesky domains. Reddit refuses
  automated clients and is not covered.
- **Files.** They are **not scanned for malware**: open the originals with care. The parsers are
  isolated by a separate process and resource limits, not by a sandbox: they run as your user
  and the system does not block their network access. Only metadata is read: no text, OCR, face
  or object recognition, no reverse image search. A password-protected PDF only says that it is
  protected. Old Office formats (DOC, XLS, PPT), audio and video are not supported.
- **Direct plugins** look at the home page of a domain only (no URL targets yet) and at one
  certificate. Technology detection relies on a small built-in set of signatures: many
  technologies are not recognized, and a detection is a clue, not a proof.
- **STIX.** Checked with the `stix2` library, not yet imported into MISP or OpenCTI. Facts are
  kept in a custom property that other platforms show as raw data, not as their own objects.
- **Not implemented yet:**
  - PDF reports (print the HTML report instead);
  - a connected mode (API) and workers: everything runs locally and in sequence.
- **Correlation.** Entities are matched by their exact normalized value. There is no fuzzy
  matching, and an inferred relation only means two entities share one resource.
- **crt.sh.** The public service is often overloaded and can fail for a while.
- **Threats.** URLhaus and ThreatFox need your abuse.ch key: they were tested on synthetic answers
  and, live, only up to the refusal of an invalid key. The same holds for VirusTotal. OTX was
  run live on public indicators (its lookups work with any key). Lists are
  matched on the exact address, network or host: a domain is not resolved to check its addresses
  (collect its `dns-records`, then add the addresses as targets). GreyNoise and InternetDB
  receive the address; they can be unavailable or rate-limited.
- **Evidence.** DNS answers are kept in a text form, not as raw DNS packets. A response cut by
  the per-run limits is not kept.
- **Secrets.** In the keyring they are as safe as the keyring itself (it is unlocked with your
  session). In the configuration file they are protected by file permissions, not encrypted. The
  seal key is a file protected by permissions, not encrypted either.
- **Timestamps.** Tested against FreeTSA and DFN (`https://zeitstempel.dfn.de`). The token parser
  is strict about DER encoding: some authorities, Sectigo for one, send tokens it refuses. Their
  value depends on the authority you trust and on keeping its root genuine; certificate revocation
  is not checked.
- **Network.** DNS rebinding is reduced but not fully excluded (see the network policy).
- **PostgreSQL.** No driver is installed.
- **Scope history and seals.** Seal manifests list the evidence, not the scope: a change of the
  scope is not signed. The history lives in the local database, like the audit trail; someone who
  can write to that file can alter both.
