"""HTTP transport and SQLite-backed request journal for Exposure Stage 1."""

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
    Fleet, ID, Refusal, conflict, contains, fields, invalid, missing, validate, validate_reset, version,
)


ROUTES = (
    ("POST", r"/releases", ("feed",), "release"),
    ("POST", r"/advisories", ("feed",), "advisory"),
    ("POST", r"/advisories/([^/]+)/exploited", ("feed",), "exploited"),
    ("GET", r"/advisories/([^/]+)", ("ops",), "get_advisory"),
    ("POST", r"/deployments/([^/]+)/scans", ("scanner",), "scan"),
    ("POST", r"/deployments/([^/]+)/changes", ("ops",), "change"),
    ("GET", r"/deployments/([^/]+)", ("team", "ops"), "get_deployment"),
    ("GET", r"/exposures", ("team", "ops"), "exposures"),
    ("GET", r"/summary", ("ops",), "summary"),
    ("POST", r"/tokens", ("ops",), "token"),
    ("POST", r"/plans", ("ops",), "plan"),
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


def project(fleet, record):
    caller, key, path, operation, target, body, status, response = record
    if status in (200, 201):
        fleet.apply(operation, target, body, response)
    fleet.replies[(tuple(caller), key)] = (path, encode(body), status, response)


class Service:
    def __init__(self, path):
        self.lock = Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS baseline (reset TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY, record TEXT NOT NULL)")
        row = self.db.execute("SELECT reset FROM baseline").fetchone()
        self.reset = json.loads(row[0]) if row else None
        self.fleet = Fleet(self.reset)
        for (record,) in self.db.execute("SELECT record FROM journal ORDER BY seq"):
            project(self.fleet, json.loads(record))

    def replace(self, reset, records, fleet):
        with self.db:
            self.db.execute("DELETE FROM baseline")
            self.db.execute("DELETE FROM journal")
            self.db.execute("INSERT INTO baseline VALUES (?)", (encode(reset),))
            self.db.executemany("INSERT INTO journal (record) VALUES (?)",
                                ((encode(record),) for record in records))
        self.reset = reset
        self.fleet = fleet

    def export(self):
        records = [json.loads(record) for (record,) in
                   self.db.execute("SELECT record FROM journal ORDER BY seq")]
        state = {"format": "exposure-stage-1", "reset": self.reset, "journal": records}
        return {"state": state, "checksum": hashlib.sha256(encode(state).encode("ascii")).hexdigest()}

    def restore(self, document):
        fields(document, ("state", "checksum"))
        state = document["state"]
        fields(state, ("format", "reset", "journal"))
        if state["format"] != "exposure-stage-1" or not isinstance(state["journal"], list):
            invalid("Unrecognized state format.")
        checksum = hashlib.sha256(encode(state).encode("ascii")).hexdigest()
        if document["checksum"] != checksum:
            invalid("State checksum does not match.")
        reset, records = state["reset"], state["journal"]
        if reset is not None:
            validate_reset(reset)
        elif records:
            invalid("A journal requires a reset baseline.")
        fleet = Fleet(reset)
        for record in records:
            try:
                self.restore_record(fleet, record)
            except (AttributeError, KeyError, TypeError, ValueError, Refusal):
                invalid("Invalid journal entry.")
        self.replace(reset, records, fleet)

    @staticmethod
    def restore_record(fleet, record):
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
        validate(body=body, operation=operation)
        if operation in ("scan", "change"):
            fleet.deployment(target, identity)
        if operation == "exploited" and target not in fleet.advisories:
            missing()
        try:
            if operation == "plan" and status == 201:
                if body["day"] < fleet.day or body["day"] in fleet.plans:
                    invalid("Invalid saved plan day.")
                fields(response, ("plan",))
                fields(response["plan"], ("day", "slots", "upgrades"))
                plan = response["plan"]
                if plan["day"] != body["day"] or plan["slots"] != body["slots"]:
                    invalid("Invalid saved plan.")
                upgrades = plan["upgrades"]
                if not isinstance(upgrades, list) or len(upgrades) > plan["slots"]:
                    invalid("Invalid saved upgrades.")
                seen = set()
                for upgrade in upgrades:
                    fields(upgrade, ("deployment_id", "package", "version"))
                    did, package = upgrade["deployment_id"], upgrade["package"]
                    deployment = fleet.deployment(did, identity)
                    candidate = version(upgrade["version"])
                    if ((did, package) in seen or plan["day"] % 7 not in deployment["windows"]
                            or upgrade["version"] != fleet.releases.get(package, {}).get(candidate)
                            or candidate <= fleet.running[did][package][1]
                            or not any(aid in fleet.open[did] and not contains(ranges, candidate)
                                       for aid, ranges in fleet.by_package[package].items())):
                        invalid("Invalid saved upgrade.")
                    seen.add((did, package))
                expected = (201, response)
            else:
                expected = fleet.prepare(operation, target, body)
        except Refusal as failure:
            expected = (failure.status, failure.body)
        if encode(expected) != encode((status, response)):
            invalid("Journal response does not match the request.")
        project(fleet, record)

    def handle(self, method, path, query, headers, raw):
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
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
            deployment = self.fleet.deployment(target, caller)
        if operation in ("exploited", "get_advisory"):
            advisory = self.fleet.advisories.get(target)
            if advisory is None:
                missing()

        if operation == "get_deployment":
            return 200, {"deployment": deployment}
        if operation == "get_advisory":
            return 200, {"advisory": advisory}
        if operation == "summary":
            return 200, self.fleet.summary()
        if operation == "exposures":
            return 200, self.list_exposures(query, caller)

        body = parse(raw)
        validate(operation, body)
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
            status, response = self.fleet.prepare(operation, target, body)
        except Refusal as failure:
            status, response = failure.status, failure.body
        record = (caller, key, path, operation, target, body, status, response)
        with self.db:
            self.db.execute("INSERT INTO journal (record) VALUES (?)", (encode(record),))
        project(self.fleet, record)
        return status, response

    def list_exposures(self, query, caller):
        try:
            params = parse_qs(query, keep_blank_values=True, max_num_fields=100)
        except ValueError:
            invalid("Too many query parameters.")
        deployment_ids = params.get("deployment_id", [])
        for did in deployment_ids:
            self.fleet.deployment(did, caller)
        if params.keys() - {"deployment_id", "limit", "after"} or any(len(v) != 1 for v in params.values()):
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
        return self.fleet.exposures(caller, deployment_ids[0] if deployment_ids else None,
                                    int(significant), after)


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
        data = encode(body).encode("ascii") if body is not None else b""
        try:
            self.send_response(status)
            if data:
                self.send_header("Content-Type", "application/json")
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
