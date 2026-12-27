# Infrastructure

Docker image, Compose stack and HTTPS proxy for ThreatLens v0.1.

> **Not run yet.** The development machine denies access to the Docker socket, so nothing here
> has been built or started. The files were only checked statically, and the database steps were
> run by hand against a local PostgreSQL 18.7. Expect to fix something on the first start.

## Secrets

Compose mounts each file at `/run/secrets`. The directory is ignored by git.

```bash
cd infrastructure
install -d -m 700 secrets
for name in owner_db_password app_db_password jwt_secret; do
  openssl rand -hex 32 > "secrets/$name"
done
chmod 644 secrets/*
```

The files are readable by all because containers read them under different user IDs (PostgreSQL
uses 999, the backend 1000). The `700` directory keeps other users of the host out.

`owner_db_password` is used only the first time the database volume is created. To change it
later, also run `ALTER ROLE tl_owner PASSWORD ...`. To change `app_db_password`, replace the file
and start the stack again. Replacing `jwt_secret` signs everybody out.

## Start

```bash
docker compose up --build                      # database, migrations, API and worker
docker compose run --rm api python -m app.cli create-user --email you@example.com --role administrator
```

For the HTTPS demo, build the web client first:

```bash
(cd ../frontend && npm ci && npm run build)
docker compose --profile demo up --build       # https://localhost
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ca.pem
```

Import `ca.pem` into the browser and pass it to agents with `--ca-file`. It is a public
certificate. The CA's private key stays in the `caddy_data` volume and must never be shared.

To serve another host name, set both variables:
`THREATLENS_HOST=tl.example ALLOWED_ORIGINS=https://tl.example`.

## Daily

Run `docker compose run --rm api python -m app.cli retention-cleanup` once a day, for example from
cron. It deletes events received over 30 days ago, except the evidence of an incident.

## Database roles

| Role | Used by | May do |
|---|---|---|
| `tl_owner` | `migrate` | Everything. The image makes it a superuser, so it could tamper with the audit log |
| `tl_app` | `api`, `worker`, admin commands | Read and write rows. Only `SELECT` and `INSERT` on `audit_log` and `risk_scores` |

Migration 0001 creates `tl_app` without a password. `migrate` then runs
`app.cli set-app-db-password`, which hashes the password on the client, so it never appears in the
server log.

## Limits

- Run **one** `api` process and **one** `worker`. Rate limits and correlation state are in memory.
- `edge` uses the fixed subnet `172.31.250.0/24`, because the API trusts `X-Forwarded-For` only from
  Caddy's address. If the subnet clashes with your network, change it in both places in `compose.yaml`.
