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

# A service selected by address must land on a real host octet.
IPV4_RE = re.compile(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$')

MIN_PORT = 1
MAX_PORT = 65535
MIN_OCTET = 1
MAX_OCTET = 254

# How a --service value picks the service out of a team's address space.
MODE_AUTO = 'auto'    # let the farm config decide (a name may use both)
MODE_PORT = 'port'    # same IP as the team, service differs by port
MODE_IP = 'ip'        # same subnet, service differs by the last IP octet
SERVICE_MODES = (MODE_AUTO, MODE_PORT, MODE_IP)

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


def _known(mapping):
    return {str(key).strip(): value for key, value in (mapping or {}).items()}


def _resolve(service, mapping, kind, unit, noun, low, high):
    """Shared body of the two modes: look a name up, else read it as a number."""
    if service is None:
        return None, None

    name = str(service).strip()
    if not name:
        raise InvalidTargetError('Empty --service value')

    known = _known(mapping)

    try:
        value = int(str(known[name] if name in known else name).strip())
    except (TypeError, ValueError):
        raise InvalidTargetError(
            'Unknown service "{}", and it is not {} either. '
            'Known {}-addressed services from the farm config: {}'.format(
                name, unit, kind, ', '.join(sorted(known)) or '<none>'))

    if not low <= value <= high:
        raise InvalidTargetError('{} {} for service "{}" is out of range ({}-{})'.format(
            noun, value, name, low, high))

    return (name if name in known else None), value


def resolve_service_port(service, service_ports=None):
    """
    Port mode: every service of a team shares the team's IP and differs by port.

    Resolves a --service value into (service name or None, port or None).
    `service` is either a name from SERVICE_PORTS in the farm config
    (e.g. "warung") or a raw port number (e.g. "8080").
    """
    return _resolve(service, service_ports, 'port', 'a port number', 'Port',
                    MIN_PORT, MAX_PORT)


def resolve_service_host(service, service_hosts=None):
    """
    IP mode: services differ by address, e.g. 10.3.X.Y with Y the service id.

    Resolves a --service value into (service name or None, last octet or None).
    `service` is either a name from SERVICE_HOSTS in the farm config
    (e.g. "notes") or a raw last octet (e.g. "3").
    """
    return _resolve(service, service_hosts, 'IP', 'an IP octet', 'Last octet',
                    MIN_OCTET, MAX_OCTET)


def resolve_service(service, mode=MODE_AUTO, service_ports=None, service_hosts=None):
    """
    Resolve a --service value into (service name or None, port, last octet).

    In `auto` the farm config decides which mode applies: a name listed in
    SERVICE_HOSTS is addressed by IP, one in SERVICE_PORTS by port, and a name
    in both by IP *and* port. An unknown value falls back to a raw port number,
    which is what the client did before IP mode existed.
    """
    if service is None:
        return None, None, None

    if mode not in SERVICE_MODES:
        raise InvalidTargetError('Unknown service mode "{}", expected one of: {}'.format(
            mode, ', '.join(SERVICE_MODES)))

    name = str(service).strip()
    if not name:
        raise InvalidTargetError('Empty --service value')

    if mode == MODE_PORT:
        label, port = resolve_service_port(name, service_ports)
        return label, port, None

    if mode == MODE_IP:
        label, octet = resolve_service_host(name, service_hosts)
        return label, None, octet

    ports, hosts = _known(service_ports), _known(service_hosts)
    if name in ports or name in hosts:
        port = resolve_service_port(name, ports)[1] if name in ports else None
        octet = resolve_service_host(name, hosts)[1] if name in hosts else None
        return name, port, octet

    if not name.isdigit():
        raise InvalidTargetError(
            'Unknown service "{}", and it is not a port number either. '
            'Known services from the farm config: by port: {}; by ip: {}. '
            'Pass a raw last octet with --service-mode ip.'.format(
                name,
                ', '.join(sorted(ports)) or '<none>',
                ', '.join(sorted(hosts)) or '<none>'))

    label, port = resolve_service_port(name, ports)
    return label, port, None


def apply_service_host(addr, octet):
    """IP mode: swap the last octet of a team address for the service's."""
    if octet is None or addr == WILDCARD:
        return addr

    match = IPV4_RE.match(addr)
    if match is None:
        raise InvalidTargetError(
            'Service is addressed by IP, but team address {!r} is not an IPv4 '
            'address; use --service-mode port for this farm'.format(addr))

    return '{}.{}.{}.{}'.format(match.group(1), match.group(2), match.group(3), octet)


def build_targets(teams, service=None, mode=MODE_AUTO, service_ports=None,
                  service_hosts=None, self_teams=()):
    """
    Turn the farm's TEAMS config into a deterministic list of Targets.

    Our own team is dropped, duplicate host/port combinations are collapsed,
    and malformed entries raise InvalidTargetError instead of being attacked.
    """
    service_name, port, octet = resolve_service(service, mode, service_ports, service_hosts)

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

        # Self-exclusion above matches the TEAM address, so it keeps working in
        # IP mode where the attacked host is a different octet of that team.
        target = Target(team=name, host=apply_service_host(addr, octet),
                        port=port, service=service_name)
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
