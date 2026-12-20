"""Find upgrades and the additional version changes needed to make them legal."""

from collections import defaultdict
from functools import cache


def in_range(candidate, bounds):
    low, high = bounds
    return candidate is not None and (low is None or candidate >= low) and (high is None or candidate < high)


def broken_requirement(installed, changed, requirements):
    for source, current in installed.items():
        final = changed.get(source, current)
        for target, bounds in requirements.get((source, final), ()):
            if source not in changed and target not in changed:
                continue
            if not in_range(changed.get(target, installed.get(target)), bounds):
                return source, target, bounds
    return None


def dependency_upgrades(fleet, day, slots, deadline, base_weight):
    @cache
    def released_after(package, current):
        return tuple(sorted(candidate for candidate in fleet.releases[package]
                            if candidate > current and candidate not in fleet.yanked.get(package, ())))

    @cache
    def profile(installed_items, exposure_items):
        installed = dict(installed_items)
        exposures = defaultdict(list)
        for aid, opened in exposure_items:
            advisory = fleet.advisories[aid]
            package = advisory["ecosystem"], advisory["package"]
            severity = advisory["severity"]
            weight = (base_weight(1, severity, advisory["exploited_day"] is not None)
                      * (5 if day > deadline(opened, severity) else 1))
            exposures[package].append((aid, weight))

        targets = {}
        for package, active in exposures.items():
            choices = []
            for candidate in released_after(package, installed[package]):
                closes = [weight for aid, weight in active
                          if not any(in_range(candidate, bounds) for bounds in fleet.by_package[package][aid])]
                if closes:
                    choices.append((candidate, sum(closes)))
            if choices:
                targets[package] = choices
        return installed, targets

    @cache
    def bundle(installed_items, package, choices, previous, batches, capacity):
        installed = dict(installed_items)
        fixed = dict(previous)

        def price(pkg, candidate):
            return int(pkg[0] == "plain" or (pkg, candidate) not in batches)

        def repair(state, remaining):
            fault = broken_requirement(installed, state, fleet.requirements)
            if fault is None:
                return tuple((pkg, candidate) for pkg, candidate in state.items() if pkg not in fixed)
            source, target, bounds = fault
            if source in state:
                if target in state or target not in installed:
                    return None
                repair_package = target
                candidates = (candidate for candidate in released_after(target, installed[target])
                              if in_range(candidate, bounds))
            else:
                repair_package = source
                candidates = (
                    candidate for candidate in released_after(source, installed[source])
                    if all(required != target or in_range(state[target], interval)
                           for required, interval in fleet.requirements.get((source, candidate), ()))
                )
            for candidate in candidates:
                cost = price(repair_package, candidate)
                if cost <= remaining:
                    state[repair_package] = candidate
                    result = repair(state, remaining - cost)
                    if result is not None:
                        return result
                    del state[repair_package]
            return None

        for candidate, _ in choices:
            cost = price(package, candidate)
            if cost <= capacity:
                result = repair(fixed | {package: candidate}, capacity - cost)
                if result is not None:
                    return result
        return None

    priorities = []
    for did, active in fleet.plan_exposures(day):
        deployment = fleet.deployments[did]
        if (not active or day % 7 not in deployment["windows"]
                or any(start <= day <= end for start, end in fleet.freezes.get(did, ()))):
            continue
        installed_items = tuple((package, parsed) for package, (_, parsed) in fleet.running[did].items())
        _, targets = profile(installed_items, tuple(active.items()))
        for package, choices in targets.items():
            score = max(weight for _, weight in choices) * deployment["criticality"]
            priorities.append((-score, did, package, installed_items, tuple(choices)))
    priorities.sort()

    selected = defaultdict(dict)
    batches = frozenset()
    upgrades = []
    while True:
        progressed = False
        for _, did, package, installed, choices in priorities:
            previous = selected[did]
            if package in previous or (slots == 0 and package[0] == "plain"):
                continue
            available_batches = batches if package[0] != "plain" else frozenset()
            result = bundle(installed, package, choices, tuple(previous.items()), available_batches, slots)
            if result is None:
                continue
            progressed = True
            for pkg, target in result:
                if pkg[0] == "plain":
                    slots -= 1
                elif (pkg, target) not in batches:
                    slots -= 1
                    batches = batches | {(pkg, target)}
                previous[pkg] = target
                upgrades.append({"deployment_id": did, "ecosystem": pkg[0], "package": pkg[1],
                                 "version": fleet.releases[pkg][target]})
        if not progressed or (slots == 0 and not batches):
            return upgrades
