#!/usr/bin/env python3
"""Verdict classification for the NeonSiege protocol. No network."""

from models import FlagStatus
from protocols.neonsiege import REJECTED_MARKERS, _classify


def check(status, expected, valid=False):
    got = _classify({'valid': valid, 'status': status})
    assert got is expected, (status, got)


for marker in REJECTED_MARKERS:
    check('STATUS_' + marker.upper().replace(' ', '_'), FlagStatus.REJECTED)
    check(marker, FlagStatus.REJECTED)

for status in ('STATUS_SERVICE_DOWN', 'STATUS_ON_HOLD', 'STATUS_SOMETHING_NEW', ''):
    check(status, FlagStatus.QUEUED)

for status in ('ok', 'valid', 'STATUS_OK', 'STATUS_ACCEPTED'):
    check(status, FlagStatus.ACCEPTED)
check('anything', FlagStatus.ACCEPTED, valid=True)
assert _classify('garbage') is FlagStatus.QUEUED

print('neonsiege: ok')
