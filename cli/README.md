# VELTRIX OSINT CLI

`veltrix` is the command-line tool of VELTRIX OSINT for analysts working in a terminal, in
scripts and in CI pipelines. It is a standalone Python program: it does not need the web
application, an API server or a database server.

**Status: foundation (version 0.1.0).** This version provides the configuration, the
investigations and their authorized scope, the local audit trail, the plugin system and the
checks. **It does not collect anything yet.** No collection plugin is shipped, and
`veltrix modules list` shows every intelligence module as `not implemented` until a plugin
provides it.

## Architecture decision

`CLAUDE.md` describes a single Core Engine that both the web application and the CLI would use.
For the CLI, the project owner chose a **standalone CLI** (2026-12-22): all its logic lives in
the `veltrix_cli` package, with no dependency on the web frontend or a future backend.

Consequences:

- The CLI keeps its own layers: `domain` (targets, scope), `services` (investigations,
  audit, doctor), `storage` (SQLAlchemy, Alembic), `plugins` (contract, discovery) and
  `commands` (Typer). Commands never touch the database directly.
- If a FastAPI backend is built later, its collection logic will have to be shared with this
  package, for example by moving `domain`, `services` and `plugins` into a library both use.
  Until then, nothing is duplicated, because the web side has no collection engine.

## Installation

Python 3.12 or later and [uv](https://docs.astral.sh/uv/) are required.

```sh
cd cli
uv sync                 # creates .venv with the pinned versions of uv.lock
uv run veltrix --help
```

To install the `veltrix` command for your user:

```sh
uv tool install ./cli
veltrix doctor
```

## Commands

| Command | What it does |
|---|---|
| `veltrix version` | Version of the CLI and of Python. |
| `veltrix doctor [--network]` | Checks Python, the configuration (and its permissions), the data directory, the database schema and the plugins. `--network` also resolves `example.org` through your resolver. |
| `veltrix config show \| path \| init [--force] \| get KEY \| set KEY VALUE` | Settings of the active profile. Secrets are always masked. |
| `veltrix config secret set NAME [--stdin] \| list \| remove NAME` | API keys and other secrets. |
| `veltrix config profile list \| use NAME [--create]` | Named profiles, for example one per engagement or team. |
| `veltrix investigation create \| list \| show \| close \| delete` | Investigations and their authorized scope. |
| `veltrix audit list [--limit N] [--action A] [--ref INV-0001]` | Local audit trail, newest first. |
| `veltrix plugins list \| info \| enable \| disable` | Installed plugins, and those that failed to load. |
| `veltrix modules list \| info` | The 12 intelligence domains and the plugins that provide them. |
| `veltrix db status \| upgrade` | Schema revision of the local database. |

Global options, placed before the command:

| Option | Effect |
|---|---|
| `--json` or `-o json` | JSON on stdout. |
| `-q`, `--quiet` | Only data and errors. |
| `-v`, `--verbose` | More details on stderr. |
| `--debug` | Debug logs (JSON on stderr) and full tracebacks. |
| `-c`, `--config FILE` | Another configuration file. |
| `-P`, `--profile NAME` | Another profile for this run. |
| `--no-color` | No colours. |

Data goes to **stdout** and messages go to **stderr**, so `veltrix --json investigation list | jq`
always receives valid JSON. In JSON mode, errors are also JSON, on stderr:
`{"error": "...", "hint": "..."}`.

### Investigations and scope

Each investigation records its authorized scope:

- an **owner**, the person accountable for the scope (default: your system user);
- a **purpose**, at least 10 characters (mandate, ticket, engagement);
- **targets**;
- an **expiry date**, at most one year ahead (default: 30 days);
- the **methods**.

```sh
veltrix investigation create \
  --name "Example audit" \
  --purpose "Engagement ENG-2026-014, written authorization" \
  --target domain:example.org --target '*.example.net' --target 203.0.113.0/24 \
  --expires 30d
```

- **Targets** are written `type:value` or as a value whose type is detected. Accepted types are
  `domain` (wildcards like `*.example.org` cover subdomains), `ip`, `cidr`, `email`, `url` and
  `username`.
- **Refused targets.** The CLI refuses private, loopback, link-local, multicast and reserved
  addresses, internal names (`.local`, `.internal`, `.corp`…), ranges wider than `/16` (IPv4)
  or `/32` (IPv6), and URLs that carry credentials.
- **Methods.** Only `passive` exists. Active methods are refused until an explicit,
  documented authorization mechanism exists.
- **Expiry.** It accepts `12h`, `30d` or `2w`, a date (`2027-01-31`, end of that day UTC) or an
  ISO date-time.
- **Status.** An investigation is `active`, `closed` or `expired`; `expired` is computed from
  the expiry date.
- **Deletion.** `delete` asks for confirmation in a terminal and requires `--yes` in scripts.

In a terminal, `create` asks for the missing values. In a script, missing values are an error,
never a silent default.

### Audit trail

Every creation, closure and deletion writes an append-only event to the local database: time,
system user, action, reference and result. The event keeps the **number and kinds** of targets,
**never their values**, so the trail can be shared without revealing the scope.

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
| `color` | `auto`, `always`, `never` | `auto` |
| `log_level` | `debug`, `info`, `warning`, `error` | `warning` |
| `database_url` | `sqlite:///…` or `postgresql://…` (empty to reset) | local SQLite |
| `network.timeout_seconds` | 0 to 120 | `10` |
| `network.user_agent` | text | `VELTRIX-OSINT-CLI` |

Environment variables:

| Variable | Effect |
|---|---|
| `VELTRIX_CONFIG` | Path of the configuration file. |
| `VELTRIX_CONFIG_DIR`, `VELTRIX_DATA_DIR` | Configuration and data directories. |
| `VELTRIX_PROFILE` | Active profile. |
| `VELTRIX_OUTPUT`, `VELTRIX_COLOR`, `VELTRIX_LOG_LEVEL`, `VELTRIX_DATABASE_URL` | Override the matching setting. |
| `VELTRIX_SECRET_<NAME>` | Secret `<name>`. It takes precedence over the file and is never written to disk. |

### Secrets

```sh
veltrix config secret set shodan_api_key          # asked without echo, twice
printf '%s' "$KEY" | veltrix config secret set shodan_api_key --stdin
VELTRIX_SECRET_SHODAN_API_KEY=... veltrix ...    # CI: environment only, nothing on disk
```

Rules:

- A secret is never accepted as a command-line argument, because arguments show up in the
  shell history and in the process list.
- A secret is never printed: `config show` and `secret list` display `********`.
- In the file, secrets are stored **in clear text**, protected only by the 0600 permissions. On
  a shared or untrusted machine, use the environment variables instead.
- Encryption, or the system keyring, is planned and not implemented.

No collection plugin exists yet, so no API key is needed today. Each future plugin will document
the key it requires (`required_configuration`) and how to obtain it.

## Plugins

A plugin is a Python package that declares an entry point in the `veltrix.plugins` group and
subclasses `veltrix_cli.plugins.base.Plugin`. The contract has two parts.

**Attributes:**

- `name`, `version`, `description`, `author`;
- `module`: one of the 12 domains;
- `supported_targets`;
- `required_configuration`: the secret names the plugin needs.

**Methods:**

- `validate(target, context)`;
- `execute(target, context)`, which returns `Observation`s carrying their source, source URL,
  method, collection time and confidence;
- `health_check(context)`.

```toml
[project.entry-points."veltrix.plugins"]
my-plugin = "my_package.plugin:MyPlugin"
```

Discovery behaves as follows:

- A plugin that fails to import, or does not respect the contract, is reported by
  `plugins list` and `doctor`; it does not stop the CLI.
- A disabled plugin stays installed but does not provide its module.

> **Limitation:** the plugin contract and discovery exist, but no command executes a plugin
> yet. Collection, observations and evidence arrive in the next batch. Plugins will run
> in-process with the user's rights, so install only plugins you trust.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Unexpected error (run again with `--debug`) |
| 2 | Wrong command line |
| 3 | Invalid configuration |
| 4 | Object not found |
| 5 | Invalid value (target, scope, setting, missing confirmation) |
| 6 | Database error |
| 7 | `doctor` found a failing check |
| 130 | Interrupted (Ctrl+C) |

## Data

- The SQLite database is `veltrix.db` in the data directory, for example
  `~/.local/share/veltrix/veltrix.db` on Linux. It is owner-only (0600).
- The schema is migrated automatically on first use, or explicitly with `veltrix db upgrade`.
  `veltrix db status` shows the revision.
- `postgresql://` URLs are accepted by the configuration, but the PostgreSQL driver is not a
  dependency yet, so they fail with a clear error.

## Development

```sh
cd cli
uv sync
uv run pytest --cov=veltrix_cli   # unit and CLI tests, synthetic data, no network
uv run ruff format --check . && uv run ruff check .
uv run mypy src tests             # strict
uv run bandit -c pyproject.toml -r src
```

The tests run each command against temporary configuration and data directories, so they never
touch your own files. They use only reserved example values: `example.org`/`.net` (RFC 2606),
`203.0.113.0/24` and `2001:db8::/32` (RFC 5737 and RFC 3849).

## Limitations of this version

- No collection module: nothing is collected, enriched or correlated yet.
- No observations, evidence or reports yet.
- No connected mode (API) and no workers: the CLI is standalone and runs locally.
- Secrets in the configuration file are protected by file permissions, not encrypted.
- No PostgreSQL driver installed.
