# iRODS Prometheus Exporter

[![Build and Publish Container](https://github.com/<owner>/<repo>/actions/workflows/container.yml/badge.svg)](https://github.com/<owner>/<repo>/actions/workflows/container.yml)

A lightweight Prometheus exporter for [iRODS](https://irods.org/) that combines **ICAT PostgreSQL catalog metrics** with a **native iRODS TCP `HEARTBEAT` probe** in a single process.

## Features

* **Independent polling loops:** Runs fast TCP liveness checks (default: 30s) without being blocked by heavier ICAT catalog queries (default: 1000s).
* **Provider & Consumer support:** Run in full mode on Catalog Providers or pass `--disable-icat` for lightweight heartbeat-only monitoring on Catalog Consumers.
* **Database-safe queries:** Opens short-lived `readonly=True, autocommit=True` PostgreSQL sessions per refresh to prevent `idle in transaction` locks and recover automatically after database restarts.
* **Container-native:** Multi-architecture (`linux/amd64`, `linux/arm64`) rootless OCI image published to GitHub Container Registry (`ghcr.io`), designed for Podman and systemd Quadlets.

## Exposed Metrics

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `irods_service_running` | Gauge | — | `1` if the iRODS server responds to a TCP `HEARTBEAT` message, `0` otherwise. |
| `irods_users` | Gauge | `type`, `status` | Number of iRODS users grouped by user type (e.g., `user`, `admin`, `group`) and status (`active`, `bot`, `inactive`). |
| `irods_user_data_count` | Gauge | `user`, `zone`, `status` | Number of data objects owned per user. |
| `irods_user_data_size` | Gauge | `user`, `zone`, `status` | Total size in bytes of data objects owned per user. |
| `irods_resource_data_count` | Gauge | `resc`, `type`, `host`, `path` | Number of data objects per storage resource (rolled up through the resource hierarchy). |
| `irods_resource_data_size` | Gauge | `resc`, `type`, `host`, `path` | Total size in bytes per storage resource (rolled up through the resource hierarchy). |
| `icat_query` | Summary | — | Time spent executing ICAT catalog queries (`icat_query_count`, `icat_query_sum`). |
| `icat_scrape_success` | Gauge | — | `1` if the most recent ICAT refresh succeeded, `0` if it failed (cached values continue to be served). |

> **Note:** Default Python GC, process, and platform collectors are disabled by default to keep `/metrics` concise. Pass `--expose-default-metrics` to re-enable them.

## Repository Structure

```text
.
├── .github/
│   └── workflows/
│       └── container.yml     # CI smoke test + multi-arch GHCR publish pipeline
├── Containerfile             # Non-root Python 3.12 container definition
├── irods_exporter.py         # Exporter source code
├── requirements.txt          # Python dependencies
└── README.md
```

## Prerequisites: Read-Only ICAT Database User

When running inside a container (or remotely), create a dedicated least-privilege PostgreSQL role instead of using the iRODS admin database credentials:

```sql
CREATE ROLE irods_metrics_ro WITH LOGIN PASSWORD 'replace_with_strong_password';
GRANT CONNECT ON DATABASE "ICAT" TO irods_metrics_ro;
GRANT USAGE ON SCHEMA public TO irods_metrics_ro;
GRANT SELECT ON TABLE r_user_main, r_data_main, r_resc_main TO irods_metrics_ro;
```

Allow this role to connect over TCP in `pg_hba.conf` (restrict the CIDR to your host or container network) and reload PostgreSQL:

```text
# Example for localhost (--network=host) or Podman bridge subnet
host    ICAT    irods_metrics_ro    127.0.0.1/32        scram-sha-256
```

## Configuration

All options can be configured via environment variables or CLI flags (CLI flags take precedence).

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--port` | `EXPORTER_PORT` | `9856` | TCP port serving `/metrics`. |
| `--expose-default-metrics` | — | `false` | Enable default Python GC/process/platform metrics. |
| `--disable-heartbeat` | — | `false` | Disable the iRODS TCP `HEARTBEAT` probe. |
| `--irods-host` | `IRODS_HOST` | `localhost` | Hostname/IP of the iRODS server to probe. |
| `--irods-port` | `IRODS_PORT` | `1247` | TCP port of the iRODS server. |
| `--heartbeat-interval` | `POLLING_INTERVAL_SECONDS` | `30` | Seconds between heartbeat checks. |
| `--heartbeat-timeout` | `HEARTBEAT_TIMEOUT_SECONDS` | `5.0` | Socket timeout in seconds for the heartbeat probe. |
| `--disable-icat` | — | `false` | Disable ICAT PostgreSQL queries (for Catalog Consumers). |
| `--icat-interval`, `--time-interval` | `ICAT_INTERVAL_SECONDS` | `1000` | Seconds between ICAT database refreshes. |
| `--db-name` | `ICAT_DB_NAME` | `ICAT` | ICAT PostgreSQL database name. |
| `--db-host` | `PGHOST` | *(libpq default)* | PostgreSQL server hostname or IP. |
| `--db-port` | `PGPORT` | *(libpq default)* | PostgreSQL server port (`5432`). |
| `--db-user` | `PGUSER` | *(libpq default)* | PostgreSQL username. |
| `--db-password` | `PGPASSWORD` | *(none)* | PostgreSQL password. |
| — | `LOG_LEVEL` | `INFO` | Logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |

## Running with Podman

### 1. Pull or Build the Image

Pull the pre-built image from GitHub Container Registry:

```bash
podman pull ghcr.io/<owner>/<repo>:latest
```

Or build it locally from source:

```bash
git clone [https://github.com/](https://github.com/)<owner>/<repo>.git
cd <repo>
podman build -t localhost/irods-exporter:latest -f Containerfile .
```

### 2. Create an Environment File (Catalog Provider)

Create `~/.config/irods-exporter.env` (for rootless Podman) or `/etc/irods-exporter.env` (for rootful Podman) and lock down its permissions:

```bash
chmod 600 ~/.config/irods-exporter.env
```

```env
EXPORTER_PORT=9856
IRODS_HOST=host.containers.internal
IRODS_PORT=1247
POLLING_INTERVAL_SECONDS=30
ICAT_INTERVAL_SECONDS=1000
ICAT_DB_NAME=ICAT
PGHOST=host.containers.internal
PGPORT=5432
PGUSER=irods_metrics_ro
PGPASSWORD=replace_with_strong_password
```

> **Localhost-only PostgreSQL:** If PostgreSQL only listens on `127.0.0.1` and rejects connections via `host.containers.internal`, set `IRODS_HOST=127.0.0.1` and `PGHOST=127.0.0.1`, and run the container with `--network=host` instead of `-p 9856:9856`.

### 3. Start the Container

**Catalog Provider (ICAT + Heartbeat):**

```bash
podman run -d \
  --name irods-exporter \
  --restart unless-stopped \
  -p 9856:9856 \
  --env-file ~/.config/irods-exporter.env \
  ghcr.io/<owner>/<repo>:latest
```

**Catalog Consumer (Heartbeat only, no database required):**

```bash
podman run -d \
  --name irods-exporter \
  --restart unless-stopped \
  -p 9856:9856 \
  -e IRODS_HOST=host.containers.internal \
  -e IRODS_PORT=1247 \
  ghcr.io/<owner>/<repo>:latest \
  --disable-icat
```

### 4. Verify Output

```bash
podman logs irods-exporter
curl -s http://localhost:9856/metrics | grep -E '^(irods_|icat_)'
```

You should see `irods_service_running 1.0` and (on Catalog Providers) `icat_scrape_success 1.0` followed by user and resource gauges.

## Production Deployment with Podman Quadlet (`systemd`)

Podman Quadlet manages containers declaratively as native `systemd` services and supports automatic registry updates.

### 1. Create the Quadlet Unit

* **Rootless (recommended):** `~/.config/containers/systemd/irods-exporter.container`
* **Rootful:** `/etc/containers/systemd/irods-exporter.container`

```ini
[Unit]
Description=iRODS Prometheus Exporter
After=network-online.target

[Container]
Image=ghcr.io/<owner>/<repo>:latest
AutoUpdate=registry
ContainerName=irods-exporter
EnvironmentFile=%h/.config/irods-exporter.env
PublishPort=9856:9856
# Uncomment the line below if PostgreSQL only listens on 127.0.0.1 (and remove PublishPort):
# Network=host
# Uncomment the line below on Catalog Consumer nodes:
# Exec=--disable-icat

[Service]
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
```

*(For rootful setups, change `EnvironmentFile=` to `/etc/irods-exporter.env` and omit `--user` from the `systemctl` commands below.)*

### 2. Enable and Start the Service

```bash
# Allow rootless user services to start at boot without an active login session
sudo loginctl enable-linger "$USER"

systemctl --user daemon-reload
systemctl --user start irods-exporter.service
systemctl --user status irods-exporter.service
```

### 3. Enable Automatic Image Updates (Optional)

Because the Quadlet sets `AutoUpdate=registry`, enabling Podman's auto-update timer automatically pulls new `:latest` builds and restarts the service cleanly:

```bash
# Test without applying changes
podman auto-update --dry-run

# Enable daily automatic updates
systemctl --user enable --now podman-auto-update.timer
```

## Running Directly with Python (Without a Container)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Catalog Provider (uses local peer auth if PGHOST/PGUSER are unset)
python3 irods_exporter.py --port 9856 --heartbeat-interval 30 --icat-interval 1000

# Catalog Consumer (psycopg2 is not required)
python3 irods_exporter.py --disable-icat --irods-host localhost --irods-port 1247
```

## Prometheus Configuration

Add the exporter targets to your `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: "irods"
    scrape_interval: 30s
    static_configs:
      - targets:
          - "irods-provider.example.org:9856"
          - "irods-consumer-01.example.org:9856"
```

## CI/CD & Releasing

The workflow in `.github/workflows/container.yml` runs automatically via GitHub Actions:

* **Pull requests to `main`:** Builds `Containerfile` and runs a `--help` smoke test to verify dependencies and imports.
* **Pushes to `main`:** Builds and publishes multi-arch images (`linux/amd64`, `linux/arm64`) tagged `:latest`, `:main`, and `:sha-<short-sha>`.
* **Version tags (`v*.*.*`):** Publishes semantic version tags (e.g., `v1.0.0` publishes `:1.0.0` and `:1.0`).

### First-Time Repository Setup

New GitHub Container Registry packages default to **private**. After the first workflow run completes:

1. Navigate to your repository's **Packages** sidebar and select `irods-exporter`.
2. Open **Package settings → Danger Zone → Change package visibility**.
3. Set visibility to **Public** so hosts can pull images without authentication.

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
