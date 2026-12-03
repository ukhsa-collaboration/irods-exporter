#!/usr/bin/env python3
"""Combined Prometheus exporter for iRODS (ICAT catalog metrics + TCP heartbeat)."""

import argparse
import logging
import os
import signal
import socket
import threading

import prometheus_client
from prometheus_client import Gauge, Summary, start_http_server
from prometheus_client.core import GaugeMetricFamily, REGISTRY

try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    psycopg2 = None

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("irods_exporter")

HEARTBEAT_REQUEST = (
    b"\x00\x00\x00\x33<MsgHeader_PI><type>HEARTBEAT</type></MsgHeader_PI>"
)
HEARTBEAT_RESPONSE = b"HEARTBEAT"


# ---------------------------------------------------------------------------
# ICAT Database Queries (from exporter.py)
# ---------------------------------------------------------------------------

def user_type(type_name):
    if not type_name:
        return "unknown"
    if "rods" in type_name:
        return type_name.split("rods", 1)[1] or type_name
    return type_name


def user_status(status):
    if status in ("", None):
        return "active"
    if status.startswith("bot-"):
        return "bot"
    if status.lower().endswith("status=valide"):
        return "active"
    return "inactive"


def query_user_numbers(cursor):
    stmt = """
    SELECT user_type_name, r_comment, COUNT(user_id) AS count
    FROM r_user_main
    GROUP BY user_type_name, r_comment
    """
    cursor.execute(stmt)

    user_dict = {}
    for row in cursor.fetchall():
        key = (
            user_type(row["user_type_name"]),
            user_status(row["r_comment"]),
        )
        user_dict[key] = user_dict.get(key, 0.0) + float(row["count"] or 0)

    return user_dict


def query_user_data_size(cursor):
    stmt = """
    SELECT d.data_owner_name,
           d.data_owner_zone,
           u.r_comment,
           COUNT(d.data_id) AS count,
           COALESCE(SUM(d.data_size), 0) AS sum
    FROM r_data_main AS d
    LEFT JOIN r_user_main AS u
           ON d.data_owner_name = u.user_name
          AND d.data_owner_zone = u.zone_name
    GROUP BY d.data_owner_name, d.data_owner_zone, u.r_comment
    """
    cursor.execute(stmt)

    result = {}
    for row in cursor.fetchall():
        key = (
            str(row["data_owner_name"] or ""),
            str(row["data_owner_zone"] or ""),
            user_status(row["r_comment"]),
        )
        prev_count, prev_size = result.get(key, (0.0, 0.0))
        result[key] = (
            prev_count + float(row["count"] or 0),
            prev_size + float(row["sum"] or 0),
        )

    return result


def query_resources(cursor):
    def resc_path(resc, resc_dict, visited=None):
        if "path" in resc:
            return resc["path"]
        if visited is None:
            visited = set()

        rid = resc["id"]
        if rid in visited:
            return ":" + resc["resc"]
        visited.add(rid)

        parent_id = resc["parent"]
        if parent_id in (0, "", None) or parent_id not in resc_dict:
            return ":" + resc["resc"]

        return resc_path(resc_dict[parent_id], resc_dict, visited) + ":" + resc["resc"]

    stmt = """
    SELECT resc_id, resc_name, resc_type_name, resc_net, resc_parent
    FROM r_resc_main
    """
    cursor.execute(stmt)

    resc_dict = {}
    for row in cursor.fetchall():
        rid = int(row["resc_id"])
        raw_parent = row["resc_parent"]
        parent_id = int(raw_parent) if raw_parent not in ("", None) else 0
        resc_dict[rid] = {
            "id": rid,
            "resc": str(row["resc_name"] or ""),
            "type": str(row["resc_type_name"] or ""),
            "host": str(row["resc_net"] or ""),
            "parent": parent_id,
            "size": 0.0,
            "count": 0.0,
        }

    # Build hierarchy path strings
    for resc in resc_dict.values():
        resc["path"] = resc_path(resc, resc_dict)

    # Query resource data size and count
    stmt = """
    SELECT resc_id,
           COUNT(data_id) AS count,
           COALESCE(SUM(data_size), 0) AS sum
    FROM r_data_main
    GROUP BY resc_id
    """
    cursor.execute(stmt)

    for row in cursor.fetchall():
        if row["resc_id"] is None:
            continue
        rid = int(row["resc_id"])
        count = float(row["count"] or 0)
        size = float(row["sum"] or 0)

        # Propagate count and size up the resource hierarchy
        visited = set()
        while rid and rid in resc_dict and rid not in visited:
            visited.add(rid)
            resc_dict[rid]["size"] += size
            resc_dict[rid]["count"] += count
            rid = resc_dict[rid]["parent"]

    return resc_dict


class iRODSICATCollector:
    """Thread-safe custom Prometheus collector backed by periodic ICAT queries."""

    def __init__(self, db_params):
        self.db_params = db_params
        self._lock = threading.Lock()
        self.user_data_size = {}
        self.users = {}
        self.rescs = {}

        self.query_time = Summary(
            "icat_query",
            "Time spent gathering metrics from ICAT",
        )
        self.scrape_success = Gauge(
            "icat_scrape_success",
            "Whether the last ICAT refresh succeeded (1) or failed (0)",
        )

    def refresh(self):
        logger.debug("Starting ICAT refresh")
        conn = None
        try:
            with self.query_time.time():
                conn = psycopg2.connect(**self.db_params)
                conn.set_session(readonly=True, autocommit=True)
                with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cursor:
                    rescs_incoming = query_resources(cursor)
                    user_data_incoming = query_user_data_size(cursor)
                    users_incoming = query_user_numbers(cursor)

            with self._lock:
                self.rescs = rescs_incoming
                self.user_data_size = user_data_incoming
                self.users = users_incoming

            self.scrape_success.set(1)
            logger.info(
                "ICAT refresh complete (%d resources, %d user buckets)",
                len(rescs_incoming),
                len(users_incoming),
            )
        except Exception:
            self.scrape_success.set(0)
            logger.exception("ICAT refresh failed; serving last cached metrics")
        finally:
            if conn is not None:
                conn.close()

    def describe(self):
        # Return empty list so registration does not trigger an empty collect()
        return []

    def collect(self):
        with self._lock:
            users = self.users
            user_data_size = self.user_data_size
            rescs = self.rescs

        if not users and not rescs and not user_data_size:
            return

        user_labels = ["user", "zone", "status"]
        uc = GaugeMetricFamily(
            "irods_user_data_count",
            "iRODS per user Data objects count",
            labels=user_labels,
        )
        us = GaugeMetricFamily(
            "irods_user_data_size",
            "iRODS per user Data objects size",
            labels=user_labels,
        )
        for key, (count, size) in user_data_size.items():
            uc.add_metric(list(key), count)
            us.add_metric(list(key), size)

        yield us
        yield uc

        u = GaugeMetricFamily(
            "irods_users",
            "iRODS users per type and status",
            labels=["type", "status"],
        )
        for (u_type, u_status), count in users.items():
            u.add_metric([u_type, u_status], count)

        yield u

        resc_labels = ["resc", "type", "host", "path"]
        rc = GaugeMetricFamily(
            "irods_resource_data_count",
            "iRODS per resource Data objects count",
            labels=resc_labels,
        )
        rs = GaugeMetricFamily(
            "irods_resource_data_size",
            "iRODS per resource Data objects size",
            labels=resc_labels,
        )
        for resc in rescs.values():
            label_values = [resc[k] for k in resc_labels]
            rc.add_metric(label_values, resc["count"])
            rs.add_metric(label_values, resc["size"])

        yield rc
        yield rs


# ---------------------------------------------------------------------------
# iRODS TCP Heartbeat Probe (from exporter (1).py)
# ---------------------------------------------------------------------------

class iRODSHeartbeatProbe:
    """Checks whether the iRODS server responds to a native HEARTBEAT message."""

    def __init__(self, host="localhost", port=1247, timeout=5.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.irods_service_running = Gauge(
            "irods_service_running",
            "The iRODS service is currently running (1) or not (0)",
        )

    def check(self):
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                sock.sendall(HEARTBEAT_REQUEST)

                chunks = []
                bytes_recd = 0
                expected_len = len(HEARTBEAT_RESPONSE)
                while bytes_recd < expected_len:
                    chunk = sock.recv(min(expected_len - bytes_recd, 2048))
                    if not chunk:
                        logger.warning("iRODS heartbeat connection closed prematurely")
                        self.irods_service_running.set(0)
                        return
                    chunks.append(chunk)
                    bytes_recd += len(chunk)

                response = b"".join(chunks)
                if response == HEARTBEAT_RESPONSE:
                    self.irods_service_running.set(1)
                else:
                    logger.warning("Unexpected iRODS heartbeat response: %r", response)
                    self.irods_service_running.set(0)
        except OSError as exc:
            logger.warning(
                "iRODS heartbeat failed (%s:%d): %s", self.host, self.port, exc
            )
            self.irods_service_running.set(0)


# ---------------------------------------------------------------------------
# Background Polling & CLI
# ---------------------------------------------------------------------------

def run_periodic(name, fn, interval_seconds, stop_event):
    logger.info("Starting %s loop (interval=%ss)", name, interval_seconds)
    while not stop_event.is_set():
        fn()
        stop_event.wait(interval_seconds)


def build_db_params(args):
    params = {"database": args.db_name}
    if args.db_host:
        params["host"] = args.db_host
    if args.db_port:
        params["port"] = args.db_port
    if args.db_user:
        params["user"] = args.db_user
    if args.db_password:
        params["password"] = args.db_password
    return params


def parse_args():
    parser = argparse.ArgumentParser(
        description="Combined Prometheus exporter for iRODS ICAT and service heartbeat"
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("EXPORTER_PORT", "9856")),
        help="TCP port to expose /metrics on (env: EXPORTER_PORT, default: 9856)",
    )
    parser.add_argument(
        "--expose-default-metrics",
        action="store_true",
        help="Keep default Python GC/process/platform metrics enabled",
    )

    # Heartbeat options
    parser.add_argument(
        "--disable-heartbeat",
        action="store_true",
        help="Disable iRODS TCP heartbeat check",
    )
    parser.add_argument(
        "--irods-host",
        default=os.getenv("IRODS_HOST", "localhost"),
        help="iRODS server hostname (env: IRODS_HOST, default: localhost)",
    )
    parser.add_argument(
        "--irods-port",
        type=int,
        default=int(os.getenv("IRODS_PORT", "1247")),
        help="iRODS server TCP port (env: IRODS_PORT, default: 1247)",
    )
    parser.add_argument(
        "--heartbeat-interval",
        type=int,
        default=int(os.getenv("POLLING_INTERVAL_SECONDS", "30")),
        help="Seconds between heartbeat checks (env: POLLING_INTERVAL_SECONDS, default: 30)",
    )
    parser.add_argument(
        "--heartbeat-timeout",
        type=float,
        default=float(os.getenv("HEARTBEAT_TIMEOUT_SECONDS", "5.0")),
        help="Socket timeout in seconds for heartbeat probe (default: 5.0)",
    )

    # ICAT options
    parser.add_argument(
        "--disable-icat",
        action="store_true",
        help="Disable ICAT PostgreSQL queries (useful on catalog consumer nodes)",
    )
    parser.add_argument(
        "--icat-interval",
        "--time-interval",
        dest="icat_interval",
        type=int,
        default=int(os.getenv("ICAT_INTERVAL_SECONDS", "1000")),
        help="Seconds between ICAT database refreshes (default: 1000)",
    )
    parser.add_argument(
        "--db-name",
        default=os.getenv("ICAT_DB_NAME", "ICAT"),
        help="ICAT PostgreSQL database name (default: ICAT)",
    )
    parser.add_argument("--db-host", default=os.getenv("PGHOST"))
    parser.add_argument("--db-port", type=int, default=int(os.getenv("PGPORT")) if os.getenv("PGPORT") else None)
    parser.add_argument("--db-user", default=os.getenv("PGUSER"))
    parser.add_argument("--db-password", default=os.getenv("PGPASSWORD"))

    return parser.parse_args()


def main():
    args = parse_args()

    if args.disable_icat and args.disable_heartbeat:
        raise SystemExit("Error: cannot disable both ICAT and heartbeat checks.")

    if not args.expose_default_metrics:
        for collector in (
            prometheus_client.GC_COLLECTOR,
            prometheus_client.PLATFORM_COLLECTOR,
            prometheus_client.PROCESS_COLLECTOR,
        ):
            try:
                REGISTRY.unregister(collector)
            except KeyError:
                pass

    stop_event = threading.Event()

    def handle_signal(signum, _frame):
        logger.info("Received signal %s, shutting down...", signum)
        stop_event.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    threads = []

    if not args.disable_heartbeat:
        probe = iRODSHeartbeatProbe(
            host=args.irods_host,
            port=args.irods_port,
            timeout=args.heartbeat_timeout,
        )
        threads.append(
            threading.Thread(
                target=run_periodic,
                args=("heartbeat", probe.check, args.heartbeat_interval, stop_event),
                daemon=True,
            )
        )

    if not args.disable_icat:
        if psycopg2 is None:
            raise SystemExit(
                "Error: psycopg2 is required unless --disable-icat is specified."
            )
        icat_collector = iRODSICATCollector(build_db_params(args))
        REGISTRY.register(icat_collector)
        threads.append(
            threading.Thread(
                target=run_periodic,
                args=("icat", icat_collector.refresh, args.icat_interval, stop_event),
                daemon=True,
            )
        )

    start_http_server(args.port)
    logger.info("Prometheus exporter listening on port %d", args.port)

    for t in threads:
        t.start()

    # Keep main thread alive until SIGINT/SIGTERM
    while not stop_event.is_set():
        stop_event.wait(1.0)


if __name__ == "__main__":
    main()
