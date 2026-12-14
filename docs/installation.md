# Installation and hardening

## Requirements

- Docker Engine with Compose v2, 2 vCPU, 4 GB RAM, 10 GB disk for a small deployment.
- The scanner image downloads Nmap from the Debian archive at build time.

## Install

```bash
cp .env.example .env
docker compose run --rm --no-deps backend dmzctl gen-key   # paste into DMZ_ENCRYPTION_KEY
python3 -c "import secrets;print(secrets.token_urlsafe(48))" # paste into DMZ_SECRET_KEY
python3 -c "import secrets;print(secrets.token_hex(24))"     # paste into REDIS_PASSWORD
# set DMZ_BOOTSTRAP_ADMIN_PASSWORD to your own password (12+ characters)
docker compose up -d --build
```

The API applies database migrations on start. It refuses to start while `DMZ_SECRET_KEY` is a
placeholder or shorter than 32 characters (in every environment), or while the bootstrap admin
password is still the `CHANGE-ME` example. The first administrator is created from
`DMZ_BOOTSTRAP_ADMIN_EMAIL`/`PASSWORD` only when the database has no users; change the password
after first login and remove it from `.env`.

Behind a TLS-intercepting proxy, pass its CA to builds without baking it into images:
`docker build --secret id=ca,src=/path/to/ca.pem ...`.

## Networks and client addresses

PostgreSQL and Redis sit on an internal `data` network with no route out; Redis requires
`REDIS_PASSWORD`. The edge nginx overwrites `X-Forwarded-For` with the real client address, and
the API trusts that header only from private addresses (`DMZ_FORWARDED_ALLOW_IPS`), so audit
log addresses cannot be chosen by the client. If a load balancer sits in front of nginx, enable
nginx's realip module for it. nginx also limits login and token refresh to 10 requests a minute
per client address.

## Placing the scanner worker

`scanner-worker` is the only container that sends traffic to targets. Run it on a host or
network segment that may reach the scopes you approve, and nowhere else. It needs the same
`.env` (database and Redis access) but no inbound ports. You can run several scanner workers
in different segments.

## Production checklist

- [ ] `DMZ_ENVIRONMENT=production` (the API refuses to start with default or short secrets).
- [ ] Unique `DMZ_SECRET_KEY`, `DMZ_ENCRYPTION_KEY`, `REDIS_PASSWORD` and database password. Back up the
      encryption key separately; without it stored configurations cannot be decrypted.
- [ ] TLS in front of nginx (or terminate TLS in nginx) and set `DMZ_CORS_ORIGINS` to your URL.
- [ ] OIDC with MFA for users (`DMZ_OIDC_*`); keep one break-glass local admin.
- [ ] PostgreSQL backups (`pg_dump` or volume snapshots) and a restore test.
- [ ] Don't publish PostgreSQL or Redis ports; the default compose file doesn't.
- [ ] Approve scopes with a written authorization reference and an expiry date.
- [ ] Subscribe to GitHub security advisories for this repository.

## Air-gapped sites

Set `DMZ_OFFLINE_MODE=true` and upload NVD JSON, the CISA KEV JSON and the EPSS CSV from
**Integrations → Vulnerability intelligence**. Build or mirror the images on a connected host.

## Upgrades

```bash
git pull && docker compose up -d --build
```

Migrations run automatically. Read `CHANGELOG.md` first; back up the database before
upgrading across minor versions.

## Load testing

`lab/loadtest.py` measures how an installation copes with a large estate. It never scans
anything: it generates scanner output for a private range and imports it through the same
parser, scope filter and ingest code that a live scan uses.

```bash
python3 lab/loadtest.py generate --out loadtest-data          # 65,535 assets in 10.50.0.0/16, about 50 MB
python3 lab/loadtest.py run --dir loadtest-data --email admin@example.com --password '...'
python3 lab/loadtest.py cleanup --email admin@example.com --password '...'   # removes the "Load Test" environment
```

Add `--environment "DMZ Lab"` to `run` and `cleanup` to load into (and later remove from) an
existing environment instead of a separate "Load Test" one.

`generate` also writes `assets.csv` (every generated asset) and `run` writes `results.json`
with the time of each step.

### Scanning the load-test range for real

The imported assets are data, not hosts, so a real scan of `10.50.0.0/16` would find nothing
and its probes would follow the default route off the machine. To scan it for real and keep
every packet local, start the range simulator:

```bash
docker compose -f docker-compose.yml -f lab/docker-compose.lab.yml -f lab/docker-compose.loadtest.yml up -d
python3 lab/loadtest.py scope --environment "DMZ Lab" --email admin@example.com --password '...'
```

`lab_loadtest` is an internal Docker network (no route out). One container, `range-sim`,
answers for every address in it with the same open ports as the generated asset list; closed
ports are refused like on a real host. `range-route` adds one route inside the scanner's
network namespace so the range is reached through `range-sim`. Then start discovery from the
Assets page: tick "Scan the entire approved scope" or enter `10.50.0.0/16`, and use the
"Top 100 TCP ports" profile for a full pass in minutes. The 16 addresses in
`10.50.255.240/28` are used by the containers themselves and are not simulated.
