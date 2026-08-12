#!/usr/bin/env python3

"""
Targeting for a single sploit: one exploit -> one service -> every enemy team.

Everything here is pure: the team list and the service->port mapping both come
from the farm config (`server/app/config.py`, served by `/api/get_config`), so
this module never discovers or scans targets on its own.
"""

import logging
import re
from dataclasses import dataclass
from typing import Optional

# `--not-per-team` runs a single sploit instance and passes this instead of a
# real address. Kept for backwards compatibility with the old client.
WILDCARD = '*'

# Hostnames and IPv4 addresses only. A colon here would mean the port was baked
# into the team list, which is exactly what `--service` is for. IPv6 literals in
# TEAMS are not supported.
HOST_RE = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$')

MIN_PORT = 1
MAX_PORT = 65535

# Per-target outcomes of a single sploit run.
SUCCESS = 'SUCCESS'
FAILED = 'FAILED'
TIMEOUT = 'TIMEOUT'
ERROR = 'ERROR'
SKIPPED = 'SKIPPED'


class InvalidTargetError(Exception):
    pass


@dataclass(frozen=True)
class Target:
    """One enemy team + the single service we are allowed to touch on it."""

    team: str
    host: str
    port: Optional[int] = None
    service: Optional[str] = None

    @property
    def endpoint(self):
        if self.port is None:
            return self.host
        return '{}:{}'.format(self.host, self.port)

    @property
    def label(self):
        # In this farm the team name usually *is* its service IP, so don't
        # print it twice.
        if self.team == self.host:
            return self.endpoint
        return '{} {}'.format(self.team, self.endpoint)


@dataclass
class AttackResult:
    """Outcome of running the sploit against exactly one target."""

    target: Target
    status: str
    started_at: float
    finished_at: float
    error: str = ''

    @property
    def duration(self):
        return self.finished_at - self.started_at


def resolve_service_port(service, service_ports=None):
    """
    Resolve a --service value into (service name or None, port or None).

    `service` is either a name from SERVICE_PORTS in the farm config
    (e.g. "warung") or a raw port number (e.g. "8080").
    """
    if service is None:
        return None, None

    name = str(service).strip()
    if not name:
        raise InvalidTargetError('Empty --service value')

    known = {str(key).strip(): value for key, value in (service_ports or {}).items()}
    raw = known[name] if name in known else name

    try:
        port = int(str(raw).strip())
    except (TypeError, ValueError):
        raise InvalidTargetError(
            'Unknown service "{}", and it is not a port number either. '
            'Known services from the farm config: {}'.format(
                name, ', '.join(sorted(known)) or '<none>'))

    if not MIN_PORT <= port <= MAX_PORT:
        raise InvalidTargetError(
            'Port {} for service "{}" is out of range ({}-{})'.format(
                port, name, MIN_PORT, MAX_PORT))

    return (name if name in known else None), port


def build_targets(teams, service=None, service_ports=None, self_teams=()):
    """
    Turn the farm's TEAMS config into a deterministic list of Targets.

    Our own team is dropped, duplicate host/port combinations are collapsed,
    and malformed entries raise InvalidTargetError instead of being attacked.
    """
    service_name, port = resolve_service_port(service, service_ports)

    if isinstance(teams, (list, tuple, set)):
        # The farm can provide a plain list of service IPs (warmup / dynamic
        # IPs). Use each address itself as the team name.
        teams = {addr: addr for addr in teams}

    excluded = {
        str(item).strip().lower()
        for item in (self_teams or ())
        if str(item).strip()
    }

    result = {}
    for name, addr in sorted(teams.items()):
        name, addr = str(name).strip(), str(addr).strip()
        if not name or not addr:
            raise InvalidTargetError(
                'Malformed team entry in the farm config: {!r} -> {!r}'.format(name, addr))
        if addr != WILDCARD and not HOST_RE.match(addr):
            raise InvalidTargetError(
                'Malformed address for team "{}": {!r} '
                '(use a bare host/IP, the port comes from --service)'.format(name, addr))

        if name.lower() in excluded or addr.lower() in excluded:
            logging.info('Skipping our own team "{}" ({})'.format(name, addr))
            continue

        target = Target(team=name, host=addr, port=port, service=service_name)
        key = (target.host, target.port)
        if key in result:
            logging.info('Skipping duplicate target {} (already covered by team "{}")'.format(
                target.endpoint, result[key].team))
            continue
        result[key] = target

    return sorted(result.values(), key=lambda item: (item.team, item.host, item.port or 0))


def format_result(result):
    mark = '[+]' if result.status == SUCCESS else '[-]'
    line = '{} {}  {}'.format(mark, result.target.label, result.status)
    if result.error:
        line += '  ({})'.format(result.error)
    return '{} in {:.1f}s'.format(line, result.duration)


def summarize(results):
    counts = {}
    for result in results:
        counts[result.status] = counts.get(result.status, 0) + 1
    return counts


def format_summary(results):
    counts = summarize(results)
    lines = ['Summary: {} targets'.format(len(results))]
    lines.append('  Successful: {}'.format(counts.get(SUCCESS, 0)))
    lines.append('  Failed:     {}'.format(
        counts.get(FAILED, 0) + counts.get(TIMEOUT, 0) + counts.get(ERROR, 0)))
    lines.append('  Skipped:    {}'.format(counts.get(SKIPPED, 0)))
    for result in results:
        if result.status not in (SUCCESS, SKIPPED):
            lines.append('  {} {}: {}'.format(
                result.target.label, result.status, result.error or 'no details'))
    return '\n'.join(lines)
