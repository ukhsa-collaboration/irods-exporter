#!/usr/bin/env python3
"""Combined Prometheus exporter for iRODS:
- ICAT catalog storage & user metrics (PostgreSQL)
- Delayed rules queue metrics incl. priority, stale & repeating rules (PostgreSQL)
- Native iRODS TCP HEARTBEAT liveness probe
- Live server info, ips client processes, and ils/iquest benchmarks (python-irodsclient)
"""

import argparse
import hashlib
import logging
import os
import signal
import socket
import ssl
import threading
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

import prometheus_client
from prometheus_client import Gauge, Summary, start_http_server
from prometheus_client.core import GaugeMetricFamily, REGISTRY

try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    psycopg2 = None

PRC_IMPORT_ERROR = None
_IRODSMessageBase = None
try:
    from irods.message import iRODSMessage
    from irods.models import Resource
    from irods.session import iRODSSession

    try:
        from irods.message import Message as _IRODSMessageBase
    except ImportError:
        _IRODSMessageBase = None
except ImportError as exc:
    PRC_IMPORT_ERROR = exc
    iRODSSession = None
    iRODSMessage = None
    Resource = None

EXPORTER_VERSION = "0.3.2"
EXPORTER_APP_NAME = "irods-prometheus-exporter"

# iRODS protocol API numbers
PROC_STAT_AN = 690
GET_MISC_SVR_INFO_AN = 700

HEARTBEAT_REQUEST = (
    b"\x00\x00\x00\x33<MsgHeader_PI><type>HEARTBEAT</type></MsgHeader_PI>"
)
HEARTBEAT_RESPONSE = b"HEARTBEAT"

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("irods_exporter")


def env_bool(name, default=False):
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def anonymize_user(username, enabled=True):
    if not username:
        return "unknown"
    if not enabled:
        return username
    return hashlib.sha256(username.encode("utf-8")).hexdigest()[:8].upper()


# ---------------------------------------------------------------------------
# ICAT Database Queries (Storage & Users)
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

    for resc in resc_dict.values():
        resc["path"] = resc_path(resc, resc_dict)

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

        visited = set()
        while rid and rid in resc_dict and rid not in visited:
            visited.add(rid)
            resc_dict[rid]["size"] += size
            resc_dict[rid]["count"] += count
            rid = resc_dict[rid]["parent"]

    return resc_dict


class iRODSICATCollector:
    """Thread-safe collector for heavy periodic ICAT storage & user queries."""

    def __init__(self, db_params):
        self.db_params = db_params
        self._lock = threading.Lock()
        self.user_data_size = {}
        self.users = {}
        self.rescs = {}

        self.query_time = Summary(
            "icat_query",
            "Time spent gathering storage and user metrics from ICAT",
        )
        self.scrape_success = Gauge(
            "icat_scrape_success",
            "Whether the last ICAT storage/user refresh succeeded (1) or failed (0)",
        )

    def refresh(self):
        logger.debug("Starting ICAT storage/user refresh")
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
            "iRODS per user Data objects size in bytes",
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
            "iRODS per resource Data objects size in bytes",
            labels=resc_labels,
        )
        for resc in rescs.values():
            label_values = [resc[k] for k in resc_labels]
            rc.add_metric(label_values, resc["count"])
            rs.add_metric(label_values, resc["size"])

        yield rc
        yield rs


# ---------------------------------------------------------------------------
# Fast ICAT Delay Queue Collector (r_rule_exec)
# ---------------------------------------------------------------------------

def query_delay_queue(cursor):
    stmt = """
    SELECT COALESCE(NULLIF(TRIM(CAST(priority AS TEXT)), ''), 'default') AS priority,
           COUNT(*) AS total_rules,
           COUNT(*) FILTER (
               WHERE TRIM(exe_time) ~ '^[0-9]+$'
                 AND CAST(TRIM(exe_time) AS BIGINT) < EXTRACT(EPOCH FROM NOW())
           ) AS stale_rules,
           COUNT(*) FILTER (
               WHERE COALESCE(TRIM(exe_frequency), '') <> ''
           ) AS repeating_rules
    FROM r_rule_exec
    GROUP BY 1
    """
    cursor.execute(stmt)
    return [
        {
            "priority": str(row["priority"]),
            "total": float(row["total_rules"] or 0),
            "stale": float(row["stale_rules"] or 0),
            "repeating": float(row["repeating_rules"] or 0),
        }
        for row in cursor.fetchall()
    ]


class iRODSDelayQueueCollector:
    """Fast PostgreSQL collector for r_rule_exec (priority, stale, and repeating rules)."""

    def __init__(self, db_params):
        self.db_params = db_params
        self._lock = threading.Lock()
        self.rows = []
        self.has_data = False

        self.scrape_success = Gauge(
            "irods_delay_queue_scrape_success",
            "Whether the last r_rule_exec query succeeded (1) or failed (0)",
        )

    def refresh(self):
        conn = None
        try:
            conn = psycopg2.connect(**self.db_params)
            conn.set_session(readonly=True, autocommit=True)
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cursor:
                incoming = query_delay_queue(cursor)

            with self._lock:
                self.rows = incoming
                self.has_data = True

            self.scrape_success.set(1)
        except Exception:
            self.scrape_success.set(0)
            logger.exception("Delay queue refresh failed; serving last cached metrics")
        finally:
            if conn is not None:
                conn.close()

    def describe(self):
        return []

    def collect(self):
        with self._lock:
            if not self.has_data:
                return
            rows = list(self.rows)

        total_g = GaugeMetricFamily(
            "irods_delay_queue_rules",
            "Number of rules currently in the iRODS delay queue by priority",
            labels=["priority"],
        )
        stale_g = GaugeMetricFamily(
            "irods_delay_queue_stale_rules",
            "Number of overdue delayed rules whose execution time is in the past",
            labels=["priority"],
        )
        repeat_g = GaugeMetricFamily(
            "irods_delay_queue_repeating_rules",
            "Number of repeating rules in the iRODS delay queue by priority",
            labels=["priority"],
        )

        if not rows:
            # Emit explicit 0 so Grafana stat panels show 0 instead of "No data"
            total_g.add_metric(["none"], 0.0)
            stale_g.add_metric(["none"], 0.0)
            repeat_g.add_metric(["none"], 0.0)
        else:
            for row in rows:
                p = row["priority"]
                total_g.add_metric([p], row["total"])
                stale_g.add_metric([p], row["stale"])
                repeat_g.add_metric([p], row["repeating"])

        yield total_g
        yield stale_g
        yield repeat_g


# ---------------------------------------------------------------------------
# python-irodsclient Collector (Server Info, ips Processes, Benchmarks)
# ---------------------------------------------------------------------------

def _wrap_raw_xml(xml_bytes):
    """Wrap raw XML bytes as an iRODS Message subclass when supported by PRC."""
    if _IRODSMessageBase is None:
        return xml_bytes

    class _RawXMLMessage(_IRODSMessageBase):
        def __init__(self, payload):
            self._payload = payload

        def pack(self):
            return self._payload

    return _RawXMLMessage(xml_bytes)


def _xml_text(root, tag, default=""):
    elem = root.find(tag)
    if elem is None or elem.text is None:
        return default
    return elem.text.strip()


def build_ssl_context(ca_cert_file=None, verify_server="hostname"):
    mode = (verify_server or "hostname").strip().lower()
    if mode == "none":
        ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    ctx = ssl.create_default_context(
        purpose=ssl.Purpose.SERVER_AUTH,
        cafile=ca_cert_file or None,
    )
    if mode == "cert":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
    elif mode == "hostname":
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        raise ValueError(
            f"Unsupported ssl_verify_server mode {verify_server!r}; "
            "expected 'hostname', 'cert', or 'none'."
        )
    return ctx


def fetch_misc_svr_info(session):
    """Call GET_MISC_SVR_INFO_AN (700) equivalent to `imiscsvrinfo`."""
    with session.pool.get_connection() as conn:
        req = iRODSMessage("RODS_API_REQ", int_info=GET_MISC_SVR_INFO_AN)
        conn.send(req)
        resp = conn.recv()

    raw = resp.msg
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    root = ET.fromstring(raw)

    boot_str = _xml_text(root, "serverBootTime", "0")
    try:
        boot_time = float(int(boot_str))
    except ValueError:
        boot_time = 0.0

    return {
        "zone": _xml_text(root, "rodsZone", session.zone or ""),
        "version": _xml_text(root, "relVersion", "unknown"),
        "api_version": _xml_text(root, "apiVersion", "unknown"),
        "boot_time": boot_time,
    }


def fetch_proc_stat(session, addr="", zone="", all_servers=False):
    """Call PROC_STAT_AN (690) equivalent to `ips`."""
    if all_servers:
        kvp_xml = "<KeyValPair_PI><ssLen>1</ssLen><keyWord>all</keyWord><svalue></svalue></KeyValPair_PI>"
    else:
        kvp_xml = "<KeyValPair_PI><ssLen>0</ssLen></KeyValPair_PI>"

    payload = (
        "<ProcStatInp_PI>"
        f"<addr>{xml_escape(addr)}</addr>"
        f"<rodsZone>{xml_escape(zone)}</rodsZone>"
        f"{kvp_xml}"
        "</ProcStatInp_PI>"
    ).encode("utf-8")

    with session.pool.get_connection() as conn:
        req = iRODSMessage(
            "RODS_API_REQ",
            msg=_wrap_raw_xml(payload),
            int_info=PROC_STAT_AN,
        )
        conn.send(req)
        resp = conn.recv()

    raw = resp.msg
    if not raw:
        return []
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    root = ET.fromstring(raw)

    row_cnt = int(_xml_text(root, "rowCnt", "0") or "0")
    if row_cnt == 0:
        return []

    sql_results = root.findall("SqlResult_PI")
    if len(sql_results) < 9:
        logger.warning("Unexpected PROC_STAT_AN column count: %d", len(sql_results))
        return []

    # Fixed iRODS ProcStat column order (procStat.h):
    # 0:PID, 1:STARTTIME, 2:CLIENT_NAME, 3:CLIENT_ZONE, 4:PROXY_NAME,
    # 5:PROXY_ZONE, 6:REMOTE_ADDR, 7:PROG_NAME, 8:SERVER_ADDR
    cols = []
    for sr in sql_results[:9]:
        vals = [(v.text or "").strip() for v in sr.findall("value")]
        cols.append(vals)

    processes = []
    for i in range(row_cnt):
        def col(idx):
            return cols[idx][i] if i < len(cols[idx]) else ""

        pid = col(0)
        start_raw = col(1)
        client_name = col(2)
        client_zone = col(3)
        remote_addr = col(6)
        # Strip trailing semicolon seen on iRODS 5.0 non-iCommand clients
        prog_name = col(7).rstrip(";").strip() or "unknown"
        server_addr = col(8)

        # Skip server separator rows emitted by rsProcStat
        if not pid or pid == "0":
            continue

        try:
            start_time = float(int(start_raw)) if start_raw else 0.0
        except ValueError:
            start_time = 0.0

        processes.append(
            {
                "pid": pid,
                "start_time": start_time,
                "client_name": client_name,
                "client_zone": client_zone,
                "remote_addr": remote_addr,
                "prog_name": prog_name,
                "server_addr": server_addr,
            }
        )

    return processes


class iRODSPRCCollector:
    """Collector using python-irodsclient for server info, ips processes, and benchmarks."""

    def __init__(
        self,
        host="localhost",
        port=1247,
        user=None,
        password=None,
        zone=None,
        env_file=None,
        auth_scheme=None,
        client_server_negotiation=None,
        client_server_policy=None,
        encryption_algorithm="AES-256-CBC",
        encryption_key_size=32,
        encryption_salt_size=8,
        encryption_num_hash_rounds=16,
        ssl_ca_cert_file=None,
        ssl_verify_server="hostname",
        timeout=15.0,
        benchmark_collection=None,
        anonymize_users=True,
        ips_all=False,
        include_self=False,
    ):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.zone = zone
        self.env_file = env_file
        self.auth_scheme = auth_scheme
        self.client_server_negotiation = client_server_negotiation
        self.client_server_policy = client_server_policy
        self.encryption_algorithm = encryption_algorithm
        self.encryption_key_size = encryption_key_size
        self.encryption_salt_size = encryption_salt_size
        self.encryption_num_hash_rounds = encryption_num_hash_rounds
        self.ssl_ca_cert_file = ssl_ca_cert_file
        self.ssl_verify_server = ssl_verify_server
        self.timeout = timeout
        self.benchmark_collection = benchmark_collection
        self.anonymize_users = anonymize_users
        self.ips_all = ips_all
        self.include_self = include_self

        self._lock = threading.Lock()
        self.has_data = False
        self.server_info = None
        self.procs_by_type = {}
        self.procs_by_user = {}
        self.total_connections = 0.0
        self.active_users = 0.0
        self.distinct_origins = 0.0
        self.avg_duration_seconds = 0.0
        self.benchmarks = {}

        self.scrape_success = Gauge(
            "irods_prc_scrape_success",
            "Whether the last python-irodsclient refresh succeeded (1) or failed (0)",
        )

    def _build_session_kwargs(self):
        kwargs = {"application_name": EXPORTER_APP_NAME}
        if self.auth_scheme:
            kwargs["authentication_scheme"] = self.auth_scheme

        use_tls = bool(
            self.client_server_negotiation
            or self.client_server_policy
            or self.ssl_ca_cert_file
        )
        if use_tls:
            kwargs["client_server_negotiation"] = (
                self.client_server_negotiation or "request_server_negotiation"
            )
            kwargs["client_server_policy"] = (
                self.client_server_policy or "CS_NEG_REQUIRE"
            )
            kwargs["encryption_algorithm"] = self.encryption_algorithm
            kwargs["encryption_key_size"] = self.encryption_key_size
            kwargs["encryption_salt_size"] = self.encryption_salt_size
            kwargs["encryption_num_hash_rounds"] = self.encryption_num_hash_rounds
            kwargs["ssl_context"] = build_ssl_context(
                ca_cert_file=self.ssl_ca_cert_file,
                verify_server=self.ssl_verify_server,
            )

        return kwargs

    def _open_session(self):
        if self.env_file:
            kwargs = {"application_name": EXPORTER_APP_NAME}
            if self.ssl_ca_cert_file or self.ssl_verify_server != "hostname":
                kwargs["ssl_context"] = build_ssl_context(
                    ca_cert_file=self.ssl_ca_cert_file,
                    verify_server=self.ssl_verify_server,
                )
            sess = iRODSSession(irods_env_file=self.env_file, **kwargs)
        else:
            kwargs = self._build_session_kwargs()
            sess = iRODSSession(
                host=self.host,
                port=self.port,
                user=self.user,
                password=self.password,
                zone=self.zone,
                **kwargs,
            )
        sess.connection_timeout = self.timeout
        return sess

    def refresh(self):
        logger.debug("Starting python-irodsclient refresh")
        try:
            with self._open_session() as session:
                # 1. Basic server info (imiscsvrinfo)
                svr_info = fetch_misc_svr_info(session)
                svr_info["host"] = session.host or self.host

                # 2. Active client processes (ips)
                now = time.time()
                raw_procs = fetch_proc_stat(session, all_servers=self.ips_all)

                procs_by_type = {}
                procs_by_user = {}
                origins = set()
                durations = []
                total_conns = 0

                for p in raw_procs:
                    if not self.include_self and p["prog_name"] == EXPORTER_APP_NAME:
                        continue

                    total_conns += 1
                    ctype = p["prog_name"]
                    procs_by_type[ctype] = procs_by_type.get(ctype, 0.0) + 1.0

                    if p["client_name"]:
                        u_label = anonymize_user(p["client_name"], self.anonymize_users)
                        procs_by_user[u_label] = procs_by_user.get(u_label, 0.0) + 1.0

                    if p["remote_addr"]:
                        origins.add(p["remote_addr"])

                    if p["start_time"] > 0 and now >= p["start_time"]:
                        durations.append(now - p["start_time"])

                avg_duration = sum(durations) / len(durations) if durations else 0.0

                # 3. Latency benchmarks (ils -d and GenQuery count equivalent to iquest)
                benchmarks = {}

                coll_path = self.benchmark_collection or f"/{session.zone}/home/{session.username}"
                t0 = time.perf_counter()
                session.collections.get(coll_path)
                benchmarks["ils_d"] = time.perf_counter() - t0

                t1 = time.perf_counter()
                list(session.query().count(Resource.name))
                benchmarks["iquest"] = time.perf_counter() - t1

            with self._lock:
                self.server_info = svr_info
                self.procs_by_type = procs_by_type
                self.procs_by_user = procs_by_user
                self.total_connections = float(total_conns)
                self.active_users = float(len(procs_by_user))
                self.distinct_origins = float(len(origins))
                self.avg_duration_seconds = float(avg_duration)
                self.benchmarks = benchmarks
                self.has_data = True

            self.scrape_success.set(1)
            logger.debug(
                "PRC refresh complete (version=%s, conns=%d, ils_d=%.3fs, iquest=%.3fs)",
                svr_info["version"],
                total_conns,
                benchmarks.get("ils_d", 0.0),
                benchmarks.get("iquest", 0.0),
            )
        except Exception:
            self.scrape_success.set(0)
            logger.exception("python-irodsclient refresh failed; serving last cached metrics")

    def describe(self):
        return []

    def collect(self):
        with self._lock:
            if not self.has_data:
                return
            svr_info = dict(self.server_info) if self.server_info else None
            procs_by_type = dict(self.procs_by_type)
            procs_by_user = dict(self.procs_by_user)
            total_conns = self.total_connections
            active_users = self.active_users
            distinct_origins = self.distinct_origins
            avg_duration = self.avg_duration_seconds
            benchmarks = dict(self.benchmarks)

        if svr_info:
            info_g = GaugeMetricFamily(
                "irods_server_info",
                "Basic iRODS server metadata from GET_MISC_SVR_INFO",
                labels=["zone", "version", "host", "api_version"],
            )
            info_g.add_metric(
                [
                    svr_info["zone"],
                    svr_info["version"],
                    svr_info["host"],
                    svr_info["api_version"],
                ],
                1.0,
            )
            yield info_g

            if svr_info["boot_time"] > 0:
                boot_g = GaugeMetricFamily(
                    "irods_server_boot_time_seconds",
                    "Unix timestamp when the iRODS server started",
                )
                boot_g.add_metric([], svr_info["boot_time"])
                yield boot_g

        by_type_g = GaugeMetricFamily(
            "irods_client_processes",
            "Active iRODS client processes grouped by client program name",
            labels=["client_type"],
        )
        for ctype, count in procs_by_type.items():
            by_type_g.add_metric([ctype], count)
        yield by_type_g

        by_user_g = GaugeMetricFamily(
            "irods_client_processes_by_user",
            "Active iRODS client processes grouped by user (hashed when anonymized)",
            labels=["user"],
        )
        for uname, count in procs_by_user.items():
            by_user_g.add_metric([uname], count)
        yield by_user_g

        total_g = GaugeMetricFamily(
            "irods_client_connections_total",
            "Total number of active iRODS client connections",
        )
        total_g.add_metric([], total_conns)
        yield total_g

        users_g = GaugeMetricFamily(
            "irods_client_active_users",
            "Number of distinct users with active iRODS client connections",
        )
        users_g.add_metric([], active_users)
        yield users_g

        origins_g = GaugeMetricFamily(
            "irods_client_connection_origins",
            "Number of distinct client origin addresses connected to iRODS",
        )
        origins_g.add_metric([], distinct_origins)
        yield origins_g

        dur_g = GaugeMetricFamily(
            "irods_client_process_duration_seconds_avg",
            "Average age in seconds of currently active iRODS client processes",
        )
        dur_g.add_metric([], avg_duration)
        yield dur_g

        bench_g = GaugeMetricFamily(
            "irods_benchmark_duration_seconds",
            "Response time in seconds for synthetic iRODS operations (ils_d, iquest)",
            labels=["operation"],
        )
        for op, secs in benchmarks.items():
            bench_g.add_metric([op], secs)
        yield bench_g


# ---------------------------------------------------------------------------
# iRODS TCP Heartbeat Probe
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
        description="Prometheus exporter for iRODS (ICAT, delay queue, heartbeat, and PRC)"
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

    # ICAT PostgreSQL options
    parser.add_argument(
        "--disable-icat",
        action="store_true",
        help="Disable all ICAT PostgreSQL queries (storage, users, and delay queue)",
    )
    parser.add_argument(
        "--disable-delay-queue",
        action="store_true",
        help="Disable fast r_rule_exec delay queue collector",
    )
    parser.add_argument(
        "--icat-interval",
        "--time-interval",
        dest="icat_interval",
        type=int,
        default=int(os.getenv("ICAT_INTERVAL_SECONDS", "1000")),
        help="Seconds between ICAT storage/user refreshes (default: 1000)",
    )
    parser.add_argument(
        "--delay-queue-interval",
        type=int,
        default=int(os.getenv("DELAY_QUEUE_INTERVAL_SECONDS", "30")),
        help="Seconds between r_rule_exec delay queue refreshes (default: 30)",
    )
    parser.add_argument(
        "--db-name",
        default=os.getenv("ICAT_DB_NAME", "ICAT"),
        help="ICAT PostgreSQL database name (default: ICAT)",
    )
    parser.add_argument("--db-host", default=os.getenv("PGHOST"))
    parser.add_argument(
        "--db-port",
        type=int,
        default=int(os.getenv("PGPORT")) if os.getenv("PGPORT") else None,
    )
    parser.add_argument("--db-user", default=os.getenv("PGUSER"))
    parser.add_argument("--db-password", default=os.getenv("PGPASSWORD"))

    # python-irodsclient options
    parser.add_argument(
        "--disable-prc",
        action="store_true",
        help="Disable python-irodsclient collector (server info, ips, benchmarks)",
    )
    parser.add_argument(
        "--prc-interval",
        type=int,
        default=int(os.getenv("PRC_INTERVAL_SECONDS", "30")),
        help="Seconds between python-irodsclient refreshes (default: 30)",
    )
    parser.add_argument(
        "--prc-timeout",
        type=float,
        default=float(os.getenv("PRC_TIMEOUT_SECONDS", "15.0")),
        help="Connection timeout in seconds for python-irodsclient (default: 15.0)",
    )
    parser.add_argument("--irods-env-file", default=os.getenv("IRODS_ENVIRONMENT_FILE"))
    parser.add_argument("--irods-user", default=os.getenv("IRODS_USER"))
    parser.add_argument("--irods-password", default=os.getenv("IRODS_PASSWORD"))
    parser.add_argument("--irods-zone", default=os.getenv("IRODS_ZONE"))
    parser.add_argument(
        "--irods-auth-scheme",
        default=os.getenv("IRODS_AUTHENTICATION_SCHEME"),
        help="iRODS authentication scheme (e.g., native, pam_password)",
    )
    parser.add_argument(
        "--irods-client-server-negotiation",
        default=os.getenv("IRODS_CLIENT_SERVER_NEGOTIATION"),
        help="Set to request_server_negotiation when iRODS uses SSL/TLS negotiation",
    )
    parser.add_argument(
        "--irods-client-server-policy",
        default=os.getenv("IRODS_CLIENT_SERVER_POLICY"),
        help="SSL negotiation policy (e.g., CS_NEG_REQUIRE, CS_NEG_DONT_CARE, CS_NEG_REFUSE)",
    )
    parser.add_argument(
        "--irods-encryption-algorithm",
        default=os.getenv("IRODS_ENCRYPTION_ALGORITHM", "AES-256-CBC"),
        help="iRODS TLS encryption algorithm (default: AES-256-CBC)",
    )
    parser.add_argument(
        "--irods-encryption-key-size",
        type=int,
        default=int(os.getenv("IRODS_ENCRYPTION_KEY_SIZE", "32")),
        help="iRODS TLS encryption key size (default: 32)",
    )
    parser.add_argument(
        "--irods-encryption-salt-size",
        type=int,
        default=int(os.getenv("IRODS_ENCRYPTION_SALT_SIZE", "8")),
        help="iRODS TLS encryption salt size (default: 8)",
    )
    parser.add_argument(
        "--irods-encryption-num-hash-rounds",
        type=int,
        default=int(os.getenv("IRODS_ENCRYPTION_NUM_HASH_ROUNDS", "16")),
        help="iRODS TLS encryption hash rounds (default: 16)",
    )
    parser.add_argument(
        "--irods-ssl-ca-cert-file",
        default=os.getenv("IRODS_SSL_CA_CERT_FILE"),
        help="Path to CA certificate bundle inside container for iRODS TLS",
    )
    parser.add_argument(
        "--irods-ssl-verify-server",
        choices=("hostname", "cert", "none"),
        default=os.getenv("IRODS_SSL_VERIFY_SERVER", "hostname").lower(),
        help="TLS server certificate verification mode: hostname, cert, or none (default: hostname)",
    )
    parser.add_argument(
        "--irods-benchmark-collection",
        default=os.getenv("IRODS_BENCHMARK_COLLECTION"),
        help="Collection path timed for ils_d benchmark (default: /<zone>/home/<user>)",
    )
    parser.add_argument(
        "--no-anonymize-users",
        action="store_true",
        default=not env_bool("IRODS_ANONYMIZE_USERS", True),
        help="Expose raw usernames instead of 8-char SHA-256 hashes in ips metrics",
    )
    parser.add_argument(
        "--irods-ips-all",
        action="store_true",
        default=env_bool("IRODS_IPS_ALL", False),
        help="Query ips processes across all servers in the zone (ALL_KW)",
    )
    parser.add_argument(
        "--include-self-process",
        action="store_true",
        default=env_bool("IRODS_INCLUDE_SELF_PROCESS", False),
        help="Include the exporter's own PRC connection in ips counts",
    )

    return parser.parse_args()


def main():
    args = parse_args()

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

    exporter_info = Gauge(
        "irods_exporter_info",
        "Version metadata for the running iRODS Prometheus exporter",
        labelnames=["version"],
    )
    exporter_info.labels(version=EXPORTER_VERSION).set(1.0)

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
        db_params = build_db_params(args)

        icat_collector = iRODSICATCollector(db_params)
        REGISTRY.register(icat_collector)
        threads.append(
            threading.Thread(
                target=run_periodic,
                args=("icat", icat_collector.refresh, args.icat_interval, stop_event),
                daemon=True,
            )
        )

        if not args.disable_delay_queue:
            dq_collector = iRODSDelayQueueCollector(db_params)
            REGISTRY.register(dq_collector)
            threads.append(
                threading.Thread(
                    target=run_periodic,
                    args=(
                        "delay_queue",
                        dq_collector.refresh,
                        args.delay_queue_interval,
                        stop_event,
                    ),
                    daemon=True,
                )
            )

    if not args.disable_prc:
        has_prc_creds = bool(
            args.irods_env_file
            or (args.irods_user and args.irods_password and args.irods_zone)
        )
        if not has_prc_creds:
            logger.warning(
                "Skipping python-irodsclient collector: set IRODS_ENVIRONMENT_FILE "
                "or IRODS_USER + IRODS_PASSWORD + IRODS_ZONE to enable it."
            )
        elif iRODSSession is None:
            raise SystemExit(
                f"Error: python-irodsclient import failed ({PRC_IMPORT_ERROR}). "
                "Install python-irodsclient or pass --disable-prc."
            )
        else:
            prc_collector = iRODSPRCCollector(
                host=args.irods_host,
                port=args.irods_port,
                user=args.irods_user,
                password=args.irods_password,
                zone=args.irods_zone,
                env_file=args.irods_env_file,
                auth_scheme=args.irods_auth_scheme,
                client_server_negotiation=args.irods_client_server_negotiation,
                client_server_policy=args.irods_client_server_policy,
                encryption_algorithm=args.irods_encryption_algorithm,
                encryption_key_size=args.irods_encryption_key_size,
                encryption_salt_size=args.irods_encryption_salt_size,
                encryption_num_hash_rounds=args.irods_encryption_num_hash_rounds,
                ssl_ca_cert_file=args.irods_ssl_ca_cert_file,
                ssl_verify_server=args.irods_ssl_verify_server,
                timeout=args.prc_timeout,
                benchmark_collection=args.irods_benchmark_collection,
                anonymize_users=not args.no_anonymize_users,
                ips_all=args.irods_ips_all,
                include_self=args.include_self_process,
            )
            REGISTRY.register(prc_collector)
            threads.append(
                threading.Thread(
                    target=run_periodic,
                    args=("prc", prc_collector.refresh, args.prc_interval, stop_event),
                    daemon=True,
                )
            )

    if not threads:
        raise SystemExit("Error: no collectors enabled.")

    start_http_server(args.port)
    logger.info(
        "iRODS Prometheus exporter v%s listening on port %d",
        EXPORTER_VERSION,
        args.port,
    )

    for t in threads:
        t.start()

    while not stop_event.is_set():
        stop_event.wait(1.0)


if __name__ == "__main__":
    main()

