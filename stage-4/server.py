"""HTTP transport and SQLite-backed request journal for Exposure Stage 4."""

from collections import defaultdict
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from threading import Lock
from urllib.parse import parse_qs, unquote, urlsplit

from domain import (
    Fleet, ID, Refusal, conflict, contains, fields, invalid, missing, named_package, package_key,
    validate, validate_reset, version,
)
from versions import ECOSYSTEMS
from planning import broken_requirement


DASHBOARD = Path(__file__).with_name("dashboard.html").read_bytes()


ROUTES = (
    ("POST", r"/releases", ("feed",), "release"),
    ("POST", r"/yanks", ("feed",), "yank"),
    ("POST", r"/advisories", ("feed",), "advisory"),
    ("POST", r"/advisories/([^/]+)/exploited", ("feed",), "exploited"),
    ("POST", r"/advisories/([^/]+)/amendments", ("feed",), "amendment"),
    ("POST", r"/advisories/([^/]+)/withdrawal", ("feed",), "withdrawal"),
    ("GET", r"/advisories/([^/]+)", ("ops",), "get_advisory"),
    ("POST", r"/deployments/([^/]+)/scans", ("scanner",), "scan"),
    ("POST", r"/deployments/([^/]+)/changes", ("ops",), "change"),
    ("GET", r"/deployments/([^/]+)", ("team", "ops"), "get_deployment"),
    ("GET", r"/exposures", ("team", "ops"), "exposures"),
    ("GET", r"/summary", ("ops",), "summary"),
    ("POST", r"/tokens", ("ops",), "token"),
    ("POST", r"/plans", ("ops",), "plan"),
    ("POST", r"/freezes", ("team", "ops"), "freeze"),
    ("POST", r"/acceptances", ("team", "ops"), "acceptance"),
)
ROUTES = tuple((method, re.compile(pattern), roles, operation)
               for method, pattern, roles, operation in ROUTES)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            invalid("Duplicate JSON field.")
        result[key] = value
    return result


def reject_constant(value):
    invalid(f"Invalid JSON constant: {value}.")


def parse(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                          parse_constant=reject_constant)
    except (ValueError, RecursionError):
        invalid("Expected a valid UTF-8 JSON body.")


def migrate_response(response):
    if "release" in response:
        release = response["release"]
        return {"release": dict(named_package(release), requires=release.get("requires", []))}
    if "advisory" in response:
        return {"advisory": dict(named_package(response["advisory"]), amended_day=None, withdrawn_day=None)}
    if "deployment" in response:
        deployment = response["deployment"]
        return {"deployment": dict(deployment, packages=list(map(named_package, deployment["packages"])))}
    if "plan" in response:
        plan = response["plan"]
        return {"plan": dict(plan, upgrades=list(map(named_package, plan["upgrades"])))}
    return response


def project(fleet, record, prior=False, pre_revision=False):
    caller, key, path, operation, target, body, status, response = record
    if status in (200, 201):
        fleet.apply(operation, target, body, migrate_response(response) if pre_revision else response,
                    historical=not prior, track_known=not pre_revision)
    fleet.replies[(tuple(caller), key)] = (path, encode(body), status, response)


class Service:
    def __init__(self, path):
        self.lock = Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS baseline (reset TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY, record TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS migration (legacy_count INTEGER NOT NULL, "
                        "prior_count INTEGER NOT NULL, revision_count INTEGER NOT NULL)")
        row = self.db.execute("SELECT reset FROM baseline").fetchone()
        self.reset = json.loads(row[0]) if row else None
        row = self.db.execute("SELECT legacy_count, prior_count, revision_count FROM migration").fetchone()
        self.legacy_count, self.prior_count, self.revision_count = row if row else (0, 0, 0)
        self.fleet = Fleet(self.reset)
        for index, (record,) in enumerate(self.db.execute("SELECT record FROM journal ORDER BY seq")):
            project(self.fleet, json.loads(record), index < self.prior_count, index < self.revision_count)
            if index + 1 == self.prior_count:
                self.fleet.history_floor = self.fleet.day
            if index + 1 == self.revision_count:
                self.fleet.scan_floor = self.fleet.known_floor = self.fleet.day

    def replace(self, reset, records, fleet, legacy_count=0, prior_count=0, revision_count=0):
        with self.db:
            self.db.execute("DELETE FROM baseline")
            self.db.execute("DELETE FROM journal")
            self.db.execute("DELETE FROM migration")
            self.db.execute("INSERT INTO baseline VALUES (?)", (encode(reset),))
            self.db.execute("INSERT INTO migration VALUES (?, ?, ?)", (legacy_count, prior_count, revision_count))
            self.db.executemany("INSERT INTO journal (record) VALUES (?)",
                                ((encode(record),) for record in records))
        self.reset = reset
        self.fleet = fleet
        self.legacy_count = legacy_count
        self.prior_count = prior_count
        self.revision_count = revision_count

    def export(self):
        records = [json.loads(record) for (record,) in
                   self.db.execute("SELECT record FROM journal ORDER BY seq")]
        state = {"format": "exposure-stage-4", "reset": self.reset, "journal": records,
                 "legacy_count": self.legacy_count, "prior_count": self.prior_count,
                 "revision_count": self.revision_count}
        return {"state": state, "checksum": hashlib.sha256(encode(state).encode("ascii")).hexdigest()}

    def restore(self, document):
        fields(document, ("state", "checksum"))
        state = document["state"]
        fields(state, ("format", "reset", "journal"), ("legacy_count", "prior_count", "revision_count"))
        if not isinstance(state["journal"], list):
            invalid("Unrecognized state format.")
        reset, records = state["reset"], state["journal"]
        format_name = state["format"]
        if format_name == "exposure-stage-1" and set(state) == {"format", "journal", "reset"}:
            legacy_count = prior_count = len(records)
        elif format_name == "exposure-stage-2" and "prior_count" not in state and "revision_count" not in state:
            legacy_count, prior_count = state.get("legacy_count"), len(records)
        elif format_name == "exposure-stage-4" or (format_name == "exposure-stage-3" and "revision_count" not in state):
            legacy_count, prior_count = state.get("legacy_count"), state.get("prior_count")
        else:
            invalid("Unrecognized state format.")
        revision_count = state.get("revision_count") if format_name == "exposure-stage-4" else len(records)
        if (type(legacy_count) is not int or type(prior_count) is not int or type(revision_count) is not int
                or not 0 <= legacy_count <= prior_count <= revision_count <= len(records)):
            invalid("Invalid migration journal counts.")
        checksum = hashlib.sha256(encode(state).encode("ascii")).hexdigest()
        if document["checksum"] != checksum:
            invalid("State checksum does not match.")
        if reset is not None:
            validate_reset(reset)
        elif records:
            invalid("A journal requires a reset baseline.")
        fleet = Fleet(reset)
        for index, record in enumerate(records):
            try:
                self.restore_record(fleet, record, index < legacy_count, index < prior_count,
                                    index < revision_count)
            except (AttributeError, KeyError, TypeError, ValueError, Refusal):
                invalid("Invalid journal entry.")
            if index + 1 == prior_count:
                fleet.history_floor = fleet.day
            if index + 1 == revision_count:
                fleet.scan_floor = fleet.known_floor = fleet.day
        self.replace(reset, records, fleet, legacy_count, prior_count, revision_count)

    @staticmethod
    def restore_record(fleet, record, legacy, prior, pre_revision):
        if not isinstance(record, list) or len(record) != 8:
            invalid("Invalid journal entry.")
        caller, key, path, operation, target, body, status, response = record
        route = next((route for route in ROUTES
                      if route[0] == "POST" and route[3] == operation), None)
        if route is None or not isinstance(caller, list) or len(caller) != 2:
            invalid("Invalid journal caller or route.")
        match = route[1].fullmatch(path)
        identity = tuple(caller)
        if (identity not in fleet.active_tokens or caller[0] not in route[2]
                or match is None or (match.group(1) if match.groups() else None) != target
                or not isinstance(key, str) or not 1 <= len(key) <= 200
                or (identity, key) in fleet.replies):
            invalid("Invalid journal identity.")
        advisory = None
        if operation in ("exploited", "amendment", "withdrawal"):
            advisory = fleet.advisories.get(target)
            if advisory is None:
                missing()
        validate(body=body, operation=operation, advisory=advisory)
        if pre_revision and (operation in ("amendment", "withdrawal", "acceptance") or "since" in body):
            invalid("Earlier journal entries cannot contain revisions.")
        if prior and "requires" in body:
            invalid("Older release entries cannot declare requirements.")
        if legacy and (operation in ("freeze", "yank") or "ecosystem" in body
                       or any("ecosystem" in entry for entry in body.get("packages", ()))):
            invalid("Unexpected Stage 2 fields in a legacy entry.")
        if operation in ("scan", "change"):
            fleet.deployment(target, identity)
        comparable = migrate_response(response) if pre_revision and status in (200, 201) else response
        if operation == "plan" and status == 201:
            Service.validate_saved_plan(fleet, identity, body, response, legacy, prior)
            project(fleet, record, prior, pre_revision)
            return
        try:
            expected = fleet.prepare(operation, target, body, identity, allow_late=not pre_revision)
        except Refusal as failure:
            expected = (failure.status, failure.body)
        if encode(expected) != encode((status, comparable)):
            invalid("Journal response does not match the request.")
        project(fleet, record, prior, pre_revision)

    @staticmethod
    def validate_saved_plan(fleet, caller, body, response, legacy, prior):
        day, capacity = body["day"], body["slots"]
        if day < fleet.day or day in fleet.plans:
            invalid("Invalid saved plan day.")
        fields(response, ("plan",))
        plan = response["plan"]
        fields(plan, ("day", "slots", "upgrades"))
        if plan["day"] != day or plan["slots"] != capacity or not isinstance(plan["upgrades"], list):
            invalid("Invalid saved plan.")
        changes, batches = defaultdict(dict), set()
        for upgrade in plan["upgrades"]:
            required = ("deployment_id", "package", "version")
            fields(upgrade, required if legacy else (*required, "ecosystem"))
            did, package = upgrade["deployment_id"], package_key(upgrade)
            deployment = fleet.deployment(did, caller)
            candidate = version(package[0], upgrade["version"])
            if (package in changes[did] or day % 7 not in deployment["windows"]
                    or any(start <= day <= end for start, end in fleet.freezes.get(did, ()))
                    or upgrade["version"] != fleet.releases.get(package, {}).get(candidate)
                    or candidate in fleet.yanked.get(package, ())
                    or candidate <= fleet.running[did][package][1]):
                invalid("Invalid saved upgrade.")
            if prior and not any(aid in fleet.open[did] and not contains(ranges, candidate)
                                 for aid, ranges in fleet.by_package[package].items()):
                invalid("Older saved upgrades must close an exposure.")
            changes[did][package] = candidate
            batches.add((package, did if package[0] == "plain" else candidate))
            if len(batches) > capacity:
                invalid("Saved plan exceeds its slots.")
        for did, upgraded in changes.items():
            installed = {package: current for package, (_, current) in fleet.running[did].items()}
            if broken_requirement(installed, upgraded, fleet.requirements) is not None:
                invalid("Saved plan breaks a requirement.")

    def handle(self, method, path, query, headers, raw):
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if method == "GET" and path == "/dashboard":
            return 200, DASHBOARD
        with self.lock:
            return self.dispatch(method, path, query, headers, raw)

    def dispatch(self, method, path, query, headers, raw):
        if method == "POST" and path == "/_test/reset":
            reset = parse(raw)
            validate_reset(reset)
            self.replace(reset, (), Fleet(reset))
            return 204, None
        if method == "GET" and path == "/_test/export":
            return 200, self.export()
        if method == "POST" and path == "/_test/import":
            self.restore(parse(raw))
            return 204, None

        auth = headers.get_all("Authorization", [])
        scheme, _, token = auth[0].partition(" ") if len(auth) == 1 else ("", "", "")
        caller = self.fleet.tokens.get(token) if scheme.lower() == "bearer" else None
        if caller is None:
            raise Refusal(401, "unauthenticated", "A current bearer token is required.")
        for route_method, pattern, roles, operation in ROUTES:
            match = pattern.fullmatch(path)
            if route_method == method and match:
                break
        else:
            missing()
        if caller[0] not in roles:
            raise Refusal(403, "forbidden", "This caller cannot use the endpoint.")

        target = match.group(1) if match.groups() else None
        if operation in ("scan", "change", "get_deployment"):
            self.fleet.deployment(target, caller)
        advisory = None
        if operation in ("exploited", "get_advisory", "amendment", "withdrawal"):
            advisory = self.fleet.advisories.get(target)
            if advisory is None:
                missing()

        if operation == "get_deployment":
            as_of = self.read_day(self.read_params(query, {"as_of"}))
            return 200, {"deployment": self.fleet.view(as_of).deployments[target]}
        if operation == "get_advisory":
            return 200, {"advisory": advisory}
        if operation == "summary":
            params = self.read_params(query, {"as_of", "known"})
            day = self.read_day(params)
            return 200, self.fleet.summary(day, self.read_known(params, day))
        if operation == "exposures":
            return 200, self.list_exposures(query, caller)

        body = parse(raw)
        validate(operation, body, advisory)
        request_keys = headers.get_all("Idempotency-Key", [])
        if len(request_keys) != 1 or not 1 <= len(request_keys[0]) <= 200:
            invalid("Expected one Idempotency-Key of 1 to 200 characters.")
        key = request_keys[0]
        previous = self.fleet.replies.get((caller, key))
        if previous is not None:
            old_path, old_body, status, response = previous
            if old_path != path or old_body != encode(body):
                conflict("idempotency_key_reuse", "The caller already used this key for another request.")
            return status, response
        try:
            status, response = self.fleet.prepare(operation, target, body, caller)
        except Refusal as failure:
            status, response = failure.status, failure.body
        record = (caller, key, path, operation, target, body, status, response)
        with self.db:
            self.db.execute("INSERT INTO journal (record) VALUES (?)", (encode(record),))
        project(self.fleet, record)
        return status, response

    @staticmethod
    def query_params(query):
        try:
            return parse_qs(query, keep_blank_values=True, max_num_fields=100)
        except ValueError:
            invalid("Too many query parameters.")

    def read_params(self, query, allowed):
        params = self.query_params(query)
        if params.keys() - allowed:
            invalid("Invalid query parameters.")
        return params

    def read_day(self, params):
        values = params.get("as_of")
        if values is None:
            return self.fleet.day
        if len(values) != 1 or not re.fullmatch(r"[0-9]+", values[0]):
            invalid("Invalid as_of day.")
        day = int(values[0])
        if not self.fleet.history_floor <= day <= self.fleet.day:
            invalid("The requested day is outside recorded history.")
        return day

    def read_known(self, params, day):
        values = params.get("known")
        if values is None:
            return None
        if "as_of" not in params or len(values) != 1 or not re.fullmatch(r"[0-9]+", values[0]):
            invalid("Invalid known day.")
        known = int(values[0])
        if not max(day, self.fleet.known_floor) <= known <= self.fleet.day:
            invalid("The known day is outside recorded knowledge.")
        return known

    def list_exposures(self, query, caller):
        params = self.query_params(query)
        deployment_ids = params.get("deployment_id", [])
        for did in deployment_ids:
            self.fleet.deployment(did, caller)
        if (params.keys() - {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"}
                or any(len(v) != 1 for key, v in params.items() if key not in ("as_of", "known"))):
            invalid("Invalid exposure query parameters.")
        limit_text = params.get("limit", ["100"])[0]
        if not re.fullmatch(r"[0-9]+", limit_text):
            invalid("Limit must be between 1 and 500.")
        significant = limit_text.lstrip("0")
        if not significant or len(significant) > 3 or int(significant) > 500:
            invalid("Limit must be between 1 and 500.")
        after = None
        if "after" in params:
            after = tuple(params["after"][0].split("/"))
            if len(after) != 2 or any(not ID.fullmatch(part) for part in after):
                invalid("The cursor must consist of two IDs separated by a slash.")
        ecosystem = params.get("ecosystem", [None])[0]
        if ecosystem is not None and ecosystem not in ECOSYSTEMS:
            invalid("Unknown ecosystem.")
        day = self.read_day(params)
        return self.fleet.exposures(caller, deployment_ids[0] if deployment_ids else None,
                                    int(significant), after, ecosystem, day, self.read_known(params, day))


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def respond(self):
        try:
            request = urlsplit(self.path)
            path = "/".join(unquote(part).replace("/", "%2F") for part in request.path.split("/"))
            size = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(size) if self.command == "POST" and size > 0 else b""
            status, body = self.server.service.handle(self.command, path, request.query, self.headers, raw)
        except Refusal as failure:
            status, body = failure.status, failure.body
        except (ValueError, RecursionError):
            failure = Refusal(422, "validation_failed", "Invalid request.")
            status, body = failure.status, failure.body
        data = body if isinstance(body, bytes) else encode(body).encode("ascii") if body is not None else b""
        try:
            self.send_response(status)
            if data:
                self.send_header("Content-Type", "text/html; charset=utf-8" if isinstance(body, bytes) else "application/json")
            if status != 204:
                self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if data:
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_request(self, code="-", size="-"):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    sys.set_int_max_str_digits(0)
    database = Path(os.environ.get("EXPOSURE_DB", "data/exposure.db"))
    database.parent.mkdir(parents=True, exist_ok=True)
    service = Service(database)
    with Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler) as server:
        server.service = service
        server.serve_forever()
