"""Validation and the in-memory projection of the durable request journal."""

from bisect import bisect_left, bisect_right, insort
from collections import defaultdict
from dataclasses import dataclass, replace
from functools import cache
from heapq import merge
import re
from versions import ECOSYSTEMS, version
from planning import dependency_upgrades


class Refusal(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.body = {"error": {"code": code, "message": message}}


def invalid(message):
    raise Refusal(422, "validation_failed", message)


def missing():
    raise Refusal(404, "not_found", "The referenced resource was not found.")


def conflict(code, message):
    raise Refusal(409, code, message)


ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def fields(obj, required, optional=()):
    if not isinstance(obj, dict) or not set(required) <= obj.keys() <= set(required) | set(optional):
        invalid("Object fields do not match the request.")


def integer(value, minimum, maximum=None):
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        invalid("Integer is outside its allowed range.")


def nonempty(value):
    if not isinstance(value, str) or not value:
        invalid("Expected a non-empty string.")


def match(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        invalid("Invalid name, ID, or version.")


def array(value):
    if not isinstance(value, list):
        invalid("Expected an array.")


def windows(value):
    array(value)
    for weekday in value:
        integer(weekday, 0, 6)
    if not value or len(set(value)) != len(value):
        invalid("Windows must be non-empty and distinct.")


def package_key(record):
    return record.get("ecosystem", "plain"), record["package"]


def named_package(record):
    return dict(record, ecosystem=record.get("ecosystem", "plain"))


def validate_package(record):
    match(record["package"], PACKAGE)
    if record.get("ecosystem", "plain") not in ECOSYSTEMS:
        invalid("Unknown ecosystem.")


def parse_version(ecosystem, text):
    if not isinstance(text, str):
        invalid("Expected a version string.")
    try:
        return version(ecosystem, text)
    except ValueError:
        invalid("Invalid version for this ecosystem.")


def validate_range(interval, ecosystem):
    fields(interval, ("introduced", "fixed"))
    low, high = parse_bounds(interval, ecosystem, parse_version)
    if low is not None and high is not None and low >= high:
        invalid("The introduced version must precede the fixed version.")


def parse_bounds(interval, ecosystem, parser=version):
    return tuple(parser(ecosystem, interval[key]) if interval[key] is not None else None
                 for key in ("introduced", "fixed"))


def validate_reset(body):
    fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = [body[name] for name in ("feed_token", "scanner_token", "ops_token")]
    array(body["teams"])
    team_ids = set()
    for team in body["teams"]:
        fields(team, ("team_id", "token"))
        match(team["team_id"], ID)
        if team["team_id"] in team_ids:
            invalid("Team IDs must be unique.")
        team_ids.add(team["team_id"])
        tokens.append(team["token"])
    for token in tokens:
        nonempty(token)
    if len(set(tokens)) != len(tokens):
        invalid("Tokens must be unique.")
    array(body["deployments"])
    deployment_ids = set()
    for deployment in body["deployments"]:
        fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        match(deployment["deployment_id"], ID)
        match(deployment["team_id"], ID)
        if deployment["deployment_id"] in deployment_ids or deployment["team_id"] not in team_ids:
            invalid("Deployment IDs must be unique and their teams must exist.")
        deployment_ids.add(deployment["deployment_id"])
        integer(deployment["criticality"], 1, 5)
        windows(deployment["windows"])


def validate(operation, body, advisory=None):
    required = {
        "release": ("package", "version"),
        "yank": ("package", "version"),
        "advisory": ("advisory_id", "package", "ranges", "severity", "likelihood"),
        "exploited": (),
        "amendment": (),
        "withdrawal": (),
        "acceptance": ("deployment_id", "advisory_id", "until"),
        "scan": ("packages",),
        "change": (),
        "token": ("token",),
        "plan": ("slots",),
        "freeze": ("deployment_id", "from", "until"),
    }[operation]
    optional = {
        "change": ("criticality", "windows"), "token": ("role", "team_id"),
        "release": ("ecosystem", "requires"), "yank": ("ecosystem",), "advisory": ("ecosystem",),
        "exploited": ("since",), "amendment": ("ranges", "severity"),
    }
    fields(body, ("day", *required), optional.get(operation, ()))
    integer(body["day"], 0)
    if operation in ("release", "yank"):
        validate_package(body)
        ecosystem = package_key(body)[0]
        parse_version(ecosystem, body["version"])
        if operation == "release":
            requirements = body.get("requires", [])
            array(requirements)
            integer(len(requirements), 0, 10)
            seen = {body["package"]}
            for requirement in requirements:
                fields(requirement, ("package", "range"))
                match(requirement["package"], PACKAGE)
                if requirement["package"] in seen:
                    invalid("Requirements must name distinct other packages.")
                seen.add(requirement["package"])
                validate_range(requirement["range"], ecosystem)
    elif operation == "advisory":
        match(body["advisory_id"], ID)
        validate_package(body)
        ecosystem = package_key(body)[0]
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        ranges = body["ranges"]
        array(ranges)
        integer(len(ranges), 1, 10)
        for interval in ranges:
            validate_range(interval, ecosystem)
    elif operation == "amendment":
        if len(body) == 1:
            invalid("An amendment must set ranges or severity.")
        if "severity" in body:
            integer(body["severity"], 0, 100)
        if "ranges" in body:
            ranges = body["ranges"]
            array(ranges)
            integer(len(ranges), 1, 10)
            for interval in ranges:
                validate_range(interval, advisory["ecosystem"])
    elif operation == "exploited" and "since" in body:
        integer(body["since"], 0, body["day"])
    elif operation == "scan":
        array(body["packages"])
        names = set()
        for entry in body["packages"]:
            fields(entry, ("package", "version"), ("ecosystem",))
            validate_package(entry)
            package = package_key(entry)
            parse_version(package[0], entry["version"])
            if package in names:
                invalid("Scan packages must be distinct.")
            names.add(package)
    elif operation == "change":
        if len(body) == 1:
            invalid("A change must set criticality or windows.")
        if "criticality" in body:
            integer(body["criticality"], 1, 5)
        if "windows" in body:
            windows(body["windows"])
    elif operation == "token":
        nonempty(body["token"])
        if ("role" in body) == ("team_id" in body):
            invalid("Specify one token target.")
        if "role" in body and body["role"] not in ("feed", "scanner"):
            invalid("The token role must be feed or scanner.")
        if "team_id" in body:
            match(body["team_id"], ID)
    elif operation == "plan":
        integer(body["slots"], 0, 1000)
    elif operation == "freeze":
        match(body["deployment_id"], ID)
        integer(body["from"], body["day"])
        integer(body["until"], body["from"])
    elif operation == "acceptance":
        match(body["deployment_id"], ID)
        match(body["advisory_id"], ID)
        integer(body["until"], body["day"])


def caller_for(body):
    return ("team", body["team_id"]) if "team_id" in body else (body["role"], "")


def bounds(advisory):
    ecosystem = package_key(advisory)[0]
    return tuple(parse_bounds(entry, ecosystem) for entry in advisory["ranges"])


def contains(ranges, candidate):
    return any((lo is None or lo <= candidate) and (hi is None or candidate < hi)
               for lo, hi in ranges)


def deadline(day, severity):
    for minimum, duration in ((90, 7), (70, 30), (40, 90), (0, 180)):
        if severity >= minimum:
            return day + duration


def base_weight(criticality, severity, exploited):
    return criticality * severity * (10 if exploited else 1)


@dataclass
class View:
    deployments: dict
    running: dict
    open: dict
    via: dict
    advisories: dict
    risk_by_deadline: dict
    acceptances: dict


class Fleet:
    def __init__(self, reset=None):
        self.day = 0
        self.deployments = {}
        self.tokens = {}
        self.active_tokens = {}
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.releases = defaultdict(dict)
        self.requirements = {}
        self.yanked = defaultdict(set)
        self.freezes = defaultdict(list)
        self.running = {}
        self.open = {}
        self.via = {}
        self.plans = {}
        self.replies = {}
        # Counts and pre-overdue weight by fix-by day. Advancing the day
        # changes which buckets are overdue without walking the exposures.
        self.risk_by_deadline = {}
        self.acceptances = {}
        self.scan_floor = 0
        self.known_floor = 0
        self.history_floor = 0
        self.history_days = []
        self.history_frames = []
        self.shared_open = set()
        self.knowledge_days = []
        self.knowledge = []
        self.sequence = 0
        self.scan_events = defaultdict(list)
        self.advisory_events = []
        if reset is not None:
            for role in ("feed", "scanner", "ops"):
                self.set_token((role, ""), reset[f"{role}_token"])
            for team in reset["teams"]:
                self.set_token(caller_for(team), team["token"])
            for deployment in reset["deployments"]:
                did = deployment["deployment_id"]
                self.deployments[did] = dict(deployment, packages=[], last_scan_day=None)
                self.running[did] = {}
                self.open[did] = {}
                self.via[did] = {}

    def frame(self, copy=False):
        maps = (self.deployments, self.running, self.open, self.via, self.advisories,
                self.risk_by_deadline, self.acceptances)
        return View(*(mapping.copy() if copy else mapping for mapping in maps))

    def view(self, day, known=None):
        if known is not None and known < self.day:
            days, frames = self.knowledge[bisect_right(self.knowledge_days, known) - 1]
            return frames[bisect_right(days, day) - 1]
        if day == self.day:
            return self.frame()
        return self.history_frames[bisect_right(self.history_days, day) - 1]

    def advance(self, day, historical, track_known):
        if historical and day > self.day:
            self.history_days.append(self.day)
            self.history_frames.append(self.frame(copy=True))
            self.shared_open = set(self.open)
            if track_known:
                self.knowledge_days.append(self.day)
                self.knowledge.append((tuple(self.history_days), tuple(self.history_frames)))
        self.day = day

    def find_roots(self, running):
        edges = {}
        targeted = set()
        for package, (_, installed) in running.items():
            targets = [target for target, _ in self.requirements.get((package, installed), ()) if target in running]
            edges[package] = targets
            targeted.update(targets)
        roots_by_package = defaultdict(set)
        for root in edges.keys() - targeted:
            pending = [root]
            seen = set()
            while pending:
                package = pending.pop()
                if package in seen:
                    continue
                seen.add(package)
                roots_by_package[package].add(root[1])
                pending.extend(edges[package])
        return {package: sorted(roots) for package, roots in roots_by_package.items()}

    def set_token(self, caller, token):
        if caller in self.active_tokens:
            self.tokens[self.active_tokens[caller]] = None
        self.active_tokens[caller] = token
        self.tokens[token] = caller

    def deployment(self, did, caller):
        deployment = self.deployments.get(did)
        if deployment is None or (caller[0] == "team" and deployment["team_id"] != caller[1]):
            missing()
        return deployment

    def prepare(self, operation, target, body, caller=None, allow_late=True):
        day = body["day"]
        minimum = max(self.scan_floor, self.day - 14) if operation == "scan" and allow_late else self.day
        if day < minimum:
            conflict("stale_time", "Day precedes the highest accepted day.")
        if operation == "release":
            package = package_key(body)
            if version(package[0], body["version"]) in self.releases.get(package, {}):
                conflict("already_released", "This version has already been released.")
            return 201, {"release": dict(named_package(body), requires=body.get("requires", []))}
        if operation == "yank":
            package = package_key(body)
            target_version = version(package[0], body["version"])
            released = self.releases.get(package, {}).get(target_version)
            if released is None:
                conflict("unknown_release", "This version has not been released.")
            if target_version in self.yanked.get(package, ()):
                conflict("already_yanked", "This release is already yanked.")
            return 200, {"yank": dict(named_package(body), version=released)}
        if operation == "advisory":
            if body["advisory_id"] in self.advisories:
                conflict("already_exists", "The advisory already exists.")
            advisory = {key: value for key, value in body.items() if key != "day"}
            return 201, {"advisory": dict(named_package(advisory), published_day=day, exploited_day=None,
                                          amended_day=None, withdrawn_day=None)}
        if operation in ("exploited", "amendment", "withdrawal"):
            advisory = self.advisories[target]
            if advisory["withdrawn_day"] is not None:
                conflict("withdrawn", "The advisory was withdrawn.")
            if operation == "amendment":
                changes = {key: value for key, value in body.items() if key != "day"}
                return 200, {"advisory": dict(advisory, **changes, amended_day=day)}
            if operation == "withdrawal":
                return 200, {"advisory": dict(advisory, withdrawn_day=day)}
            if advisory["exploited_day"] is not None:
                conflict("already_exploited", "The advisory is already flagged.")
            since = body.get("since", day)
            if since < advisory["published_day"]:
                conflict("before_publication", "Exploitation cannot precede publication.")
            return 200, {"advisory": dict(advisory, exploited_day=since)}
        if operation == "scan":
            for entry in body["packages"]:
                package = package_key(entry)
                if version(package[0], entry["version"]) not in self.releases.get(package, {}):
                    conflict("unknown_release", "A scanned version has not been released.")
            last = self.deployments[target]["last_scan_day"]
            if last is not None and day < last:
                return 200, {"deployment": self.deployments[target]}
            packages = sorted(map(named_package, body["packages"]), key=package_key)
            return 200, {"deployment": dict(self.deployments[target], packages=packages, last_scan_day=day)}
        if operation == "change":
            changes = {key: value for key, value in body.items() if key != "day"}
            return 200, {"deployment": dict(self.deployments[target], **changes)}
        if operation == "token":
            caller = caller_for(body)
            if caller not in self.active_tokens:
                missing()
            if body["token"] in self.tokens:
                conflict("token_taken", "The token has already been used.")
            return 200, {"token": {key: value for key, value in body.items() if key != "token"}}
        if operation == "freeze":
            self.deployment(body["deployment_id"], caller)
            return 201, {"freeze": body}
        if operation == "acceptance":
            did, aid = body["deployment_id"], body["advisory_id"]
            self.deployment(did, caller)
            if aid not in self.open[did]:
                conflict("not_exposed", "The deployment has no open exposure to this advisory.")
            return 201, {"acceptance": {"deployment_id": did, "advisory_id": aid,
                                        "from": day, "until": body["until"]}}
        if day in self.plans:
            conflict("already_planned", "A plan already exists for this day.")
        return 201, {"plan": dict(body, upgrades=self.upgrades(day, body["slots"]))}

    def apply(self, operation, target, body, response, historical=True, track_known=True):
        day = body["day"]
        self.sequence += 1
        if operation == "scan":
            packages = sorted(map(named_package, body["packages"]), key=package_key)
            running = {package_key(entry): (entry["version"], version(entry["ecosystem"], entry["version"]))
                       for entry in packages}
            insort(self.scan_events[target], (day, self.sequence, "scan", (packages, running)))
            if day < self.day:
                self.correct_scan(target, day)
                return
        self.advance(day, historical, track_known)
        view = self.frame()
        if operation == "release":
            package = package_key(body)
            released = version(package[0], body["version"])
            self.releases[package][released] = body["version"]
            if body.get("requires"):
                self.requirements[(package, released)] = tuple(
                    ((package[0], item["package"]), parse_bounds(item["range"], package[0]))
                    for item in body["requires"]
                )
        elif operation == "yank":
            package = package_key(body)
            self.yanked[package].add(version(package[0], body["version"]))
        elif operation == "freeze":
            self.freezes[body["deployment_id"]].append((body["from"], body["until"]))
        elif operation in ("advisory", "amendment", "withdrawal"):
            advisory = response["advisory"]
            aid, package = advisory["advisory_id"], package_key(advisory)
            old = self.advisories.get(aid)
            ranges = bounds(advisory) if advisory["withdrawn_day"] is None else ()
            self.advisories[aid] = advisory
            if ranges:
                self.by_package[package][aid] = ranges
            else:
                self.by_package[package].pop(aid, None)
            self.advisory_events.append((day, self.sequence, "advisory", (aid, package, ranges)))
            for did, packages in self.running.items():
                opened = self.open[did].get(aid)
                exposed = package in packages and contains(ranges, packages[package][1])
                if opened is not None:
                    self.adjust_risk(view, did, old, opened, -1)
                if exposed or opened is not None:
                    if did in self.shared_open:
                        self.open[did] = self.open[did].copy()
                        self.shared_open.remove(did)
                    if exposed:
                        opened = self.day if opened is None else opened
                        self.open[did][aid] = opened
                        self.adjust_risk(view, did, advisory, opened, 1)
                    else:
                        del self.open[did][aid]
        elif operation == "exploited":
            old, advisory = self.advisories[target], response["advisory"]
            for did, exposures in self.open.items():
                if target in exposures:
                    opened = exposures[target]
                    self.adjust_risk(view, did, old, opened, -1)
                    self.adjust_risk(view, did, advisory, opened, 1)
            self.advisories[target] = advisory
            if advisory["exploited_day"] < day:
                self.correct_exploitation(target, advisory["exploited_day"])
        elif operation == "scan":
            current = self.scan_exposures(self.by_package, running, self.open[target], day)
            self.update_scan(view, target, packages, running, current, day)
        elif operation == "acceptance":
            did, aid = body["deployment_id"], body["advisory_id"]
            opened, advisory = self.open[did][aid], self.advisories[aid]
            self.adjust_risk(view, did, advisory, opened, -1)
            self.acceptances[did, aid] = max(body["until"], self.acceptances.get((did, aid), 0))
            self.adjust_risk(view, did, advisory, opened, 1)
        elif operation == "change":
            old, deployment = self.deployments[target], response["deployment"]
            changed_risk = old["criticality"] != deployment["criticality"]
            if changed_risk:
                for aid, opened in self.open[target].items():
                    self.adjust_risk(view, target, self.advisories[aid], opened, -1)
            self.deployments[target] = deployment
            if changed_risk:
                for aid, opened in self.open[target].items():
                    self.adjust_risk(view, target, self.advisories[aid], opened, 1)
        elif operation == "token":
            self.set_token(caller_for(body), body["token"])
        elif operation == "plan":
            self.plans[self.day] = response["plan"]

    @staticmethod
    def scan_exposures(by_package, running, old, day):
        return {
            aid: old.get(aid, day)
            for package, (_, installed) in running.items()
            for aid, ranges in by_package.get(package, {}).items()
            if contains(ranges, installed)
        }

    def update_scan(self, view, did, packages, running, current, scan_day):
        old = view.open[did]
        for aid, opened in old.items():
            if current.get(aid) != opened:
                self.adjust_risk(view, did, view.advisories[aid], opened, -1)
        for aid, opened in current.items():
            if old.get(aid) != opened:
                self.adjust_risk(view, did, view.advisories[aid], opened, 1)
        if running != view.running[did]:
            view.running[did] = running
            view.via[did] = self.find_roots(running)
        if old != current:
            view.open[did] = current
            if view.open is self.open:
                self.shared_open.discard(did)
        view.deployments[did] = dict(view.deployments[did], packages=packages, last_scan_day=scan_day)

    def history_index(self, day):
        index = bisect_left(self.history_days, day)
        if self.history_days[index:index + 1] != [day]:
            self.history_days.insert(index, day)
            self.history_frames.insert(index, self.history_frames[index - 1])
        return index

    def correct_scan(self, did, day):
        # Replay the affected deployment, merging its effective scans with
        # advisory changes. Existing frames supply unrelated fleet state.
        index = self.history_index(day)
        packages, running, opened, scan_day = [], {}, {}, None
        active = defaultdict(dict)
        replay_from = 0
        if index:
            previous = self.history_frames[index - 1]
            packages = previous.deployments[did]["packages"]
            scan_day = previous.deployments[did]["last_scan_day"]
            running, opened = previous.running[did], previous.open[did]
            for aid, advisory in previous.advisories.items():
                if advisory["withdrawn_day"] is None:
                    active[package_key(advisory)][aid] = bounds(advisory)
            replay_from = day
        scans = self.scan_events[did]
        advisory_events = self.advisory_events
        events = merge(scans[bisect_left(scans, (replay_from,)):],
                       advisory_events[bisect_left(advisory_events, (replay_from,)):])
        event = next(events, None)
        checkpoints = [*self.history_days[index:], self.day]
        for position, checkpoint in enumerate(checkpoints, index):
            while event is not None and event[0] <= checkpoint:
                effective, _, kind, data = event
                if kind == "scan":
                    packages, running = data
                    scan_day = effective
                    opened = self.scan_exposures(active, running, opened, effective)
                else:
                    aid, package, ranges = data
                    active[package][aid] = ranges
                    was_open = aid in opened
                    exposed = package in running and contains(ranges, running[package][1])
                    if exposed != was_open:
                        opened = dict(opened)
                        if exposed:
                            opened[aid] = effective
                        else:
                            del opened[aid]
                event = next(events, None)
            live = checkpoint == self.day
            view = self.frame() if live else self.history_frames[position]
            if (running == view.running[did] and opened == view.open[did]
                    and scan_day == view.deployments[did]["last_scan_day"]):
                continue
            if not live:
                view = replace(view, open=view.open.copy(), running=view.running.copy(),
                               via=view.via.copy(), deployments=view.deployments.copy(),
                               risk_by_deadline=view.risk_by_deadline.copy())
                self.history_frames[position] = view
            self.update_scan(view, did, packages, running, opened, scan_day)
        # A replay can reuse the same exposure map for several checkpoints,
        # including the live deployment. A later advisory edit must copy it.
        self.shared_open.add(did)

    def correct_exploitation(self, aid, since):
        if not self.history_days:
            return
        index = self.history_index(max(since, self.history_days[0]))
        for position in range(index, len(self.history_days)):
            previous = self.history_frames[position]
            old = previous.advisories.get(aid)
            if old is None:
                continue
            advisory = dict(old, exploited_day=since)
            view = replace(previous, advisories=previous.advisories | {aid: advisory},
                           risk_by_deadline=previous.risk_by_deadline.copy())
            for did, exposures in view.open.items():
                if aid in exposures:
                    self.adjust_risk(view, did, old, exposures[aid], -1)
                    self.adjust_risk(view, did, advisory, exposures[aid], 1)
            self.history_frames[position] = view

    def plan_exposures(self, day):
        for did, exposures in self.open.items():
            if self.acceptances:
                exposures = {aid: opened for aid, opened in exposures.items()
                             if self.acceptances.get((did, aid), -1) < day}
            yield did, exposures

    def exposures(self, caller, did, limit, after, ecosystem, day, known):
        view = self.view(day, known)
        deployments = [did] if did is not None else sorted(view.deployments)
        found = []
        for did in deployments:
            if caller[0] == "team" and view.deployments[did]["team_id"] != caller[1]:
                continue
            if after and did < after[0]:
                continue
            for aid in sorted(view.open[did]):
                if after and (did, aid) <= after:
                    continue
                advisory = view.advisories[aid]
                package = package_key(advisory)
                if ecosystem is not None and ecosystem != package[0]:
                    continue
                if len(found) == limit:
                    return {"exposures": found, "has_more": True}
                opened = view.open[did][aid]
                fix_by = deadline(opened, advisory["severity"])
                until = view.acceptances.get((did, aid))
                accepted = until is not None and until >= day
                found.append({
                    "deployment_id": did, "advisory_id": aid,
                    "ecosystem": package[0], "package": package[1], "version": view.running[did][package][0],
                    "via": view.via[did].get(package, []),
                    "opened_day": opened, "fix_by": fix_by,
                    "exploited": advisory["exploited_day"] is not None,
                    "overdue": day > fix_by and not accepted,
                    "accepted_until": until if accepted else None,
                })
        return {"exposures": found, "has_more": False}

    @staticmethod
    def adjust_risk(view, did, advisory, opened, direction):
        severity = advisory["severity"]
        exploited = advisory["exploited_day"] is not None
        bucket = deadline(opened, severity), view.acceptances.get((did, advisory["advisory_id"]))
        count, flagged, risk = view.risk_by_deadline.get(bucket, (0, 0, 0))
        count += direction
        if count == 0:
            del view.risk_by_deadline[bucket]
        else:
            view.risk_by_deadline[bucket] = (
                count, flagged + direction * exploited,
                risk + direction * base_weight(view.deployments[did]["criticality"], severity, exploited),
            )

    def summary(self, day, known):
        result = {"day": day, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        for (fix_by, until), (count, flagged, risk) in self.view(day, known).risk_by_deadline.items():
            result["open_exposures"] += count
            result["exploited_open"] += flagged
            if until is not None and day <= until:
                continue
            if day > fix_by:
                result["overdue"] += count
                risk *= 5
            result["risk"] += risk
        return result

    def upgrades(self, day, slots):
        if slots == 0:
            return []
        if self.requirements:
            return dependency_upgrades(self, day, slots, deadline, base_weight)

        @cache
        def exposure_score(severity, exploited, opened):
            return (base_weight(1, severity, exploited)
                    * (5 if day > deadline(opened, severity) else 1))

        @cache
        def releases_for(package):
            return sorted(self.releases[package].keys() - self.yanked.get(package, set()))

        @cache
        def affected_spans(package, aid):
            releases = releases_for(package)
            spans = []
            for lo, hi in sorted(self.by_package[package][aid], key=lambda pair: pair[0] or ()):
                start = bisect_left(releases, lo) if lo is not None else 0
                stop = bisect_left(releases, hi) if hi is not None else len(releases)
                if start < stop:
                    if spans and start <= spans[-1][1]:
                        spans[-1] = (spans[-1][0], max(stop, spans[-1][1]))
                    else:
                        spans.append((start, stop))
            return spans

        @cache
        def best_release(package, current, exposures, selected=()):
            releases = releases_for(package)
            first = bisect_right(releases, current)
            if first == len(releases):
                return None

            # Sweep the released versions using range boundaries. The count
            # distinguishes zero-weight closures from versions closing nothing.
            changes = defaultdict(lambda: [0, 0])
            changes[first]
            total = 0
            for aid, score in exposures:
                total += score
                for start, stop in affected_spans(package, aid):
                    if stop <= first:
                        continue
                    start = max(start, first)
                    changes[start][0] += score
                    changes[start][1] += 1
                    changes[stop][0] -= score
                    changes[stop][1] -= 1
            remaining = covered = 0
            best = None
            options = iter(selected)
            next_selected = next(options, None)
            boundaries = sorted(changes.keys() | {len(releases)})
            for index, stop in zip(boundaries, boundaries[1:]):
                score_delta, count_delta = changes[index]
                remaining += score_delta
                covered += count_delta
                candidate = releases[index]
                if selected:
                    while next_selected is not None and next_selected < candidate:
                        next_selected = next(options, None)
                    if next_selected is None:
                        break
                    if stop < len(releases) and next_selected >= releases[stop]:
                        continue
                    candidate = next_selected
                if covered < len(exposures):
                    score = total - remaining
                    if best is None or score > best[0]:
                        best = (score, candidate)
            return best

        @cache
        def package_upgrades(installed, exposures):
            by_package = defaultdict(list)
            for aid, opened in exposures:
                advisory = self.advisories[aid]
                score = exposure_score(advisory["severity"], advisory["exploited_day"] is not None, opened)
                by_package[package_key(advisory)].append((aid, score))
            return [
                (package, current, tuple(sorted(by_package[package])))
                for package, (_, current) in installed
                if package in by_package
            ]

        candidates = []
        for did, exposures in self.plan_exposures(day):
            deployment = self.deployments[did]
            if (not exposures or day % 7 not in deployment["windows"]
                    or any(start <= day <= stop for start, stop in self.freezes.get(did, ()))):
                continue
            upgrades = package_upgrades(tuple(self.running[did].items()), tuple(exposures.items()))
            for package, current, entries in upgrades:
                best = best_release(package, current, entries)
                if best is not None:
                    score, target = best
                    candidates.append((-score * deployment["criticality"], did, package, target, current, entries))
        selected = defaultdict(set)
        upgrades = []
        for _, did, package, target, current, entries in sorted(candidates):
            if package[0] == "plain":
                if slots == 0:
                    continue
                slots -= 1
            elif target not in selected[package]:
                if slots:
                    slots -= 1
                    selected[package].add(target)
                elif selected[package]:
                    alternative = best_release(package, current, entries, tuple(sorted(selected[package])))
                    if alternative is None:
                        continue
                    _, target = alternative
                else:
                    continue
            upgrades.append({"deployment_id": did, "ecosystem": package[0], "package": package[1],
                             "version": self.releases[package][target]})
        return upgrades
