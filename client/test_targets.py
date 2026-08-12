#!/usr/bin/env python3

"""
Tests for the sploit targeting logic.

Everything is local: the "sploits" are temporary scripts that print fake flags,
so nothing here touches the network or a real CTF target.

Run with `python3 client/test_targets.py`, or with pytest if it is installed.
"""

import argparse
import os
import re
import sys
import tempfile
import textwrap
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import start_sploit
from targets import (ERROR, FAILED, MODE_IP, MODE_PORT, SKIPPED, SUCCESS, TIMEOUT,
                     AttackResult, InvalidTargetError, Target, apply_service_host,
                     build_targets, format_result, format_summary, resolve_service,
                     resolve_service_host, resolve_service_port, summarize)

# What /api/get_config serves, with synthetic values.
FARM_CONFIG = {
    'TEAMS': ['10.3.1.2', '10.3.3.2', '10.3.6.2'],
    'SELF_TEAMS': ['10.3.3.2'],
    'SERVICE_PORTS': {'warung': '8080', 'notes': '9090'},
    'SERVICE_HOSTS': {},
    'FLAG_FORMAT': r'testCTF\{[^}]+}',
}

# A farm whose services differ by address instead of by port: 10.3.<team>.<service>.
IP_FARM_CONFIG = dict(
    FARM_CONFIG,
    SERVICE_PORTS={'warung': '8080'},
    SERVICE_HOSTS={'notes': '3', 'shop': '4'},
)

FLAG_FORMAT = re.compile(FARM_CONFIG['FLAG_FORMAT'])

# Prints a flag containing the target it was given; exits 1 for one host so we
# can check that a broken target does not stop the others.
SPLOIT_SOURCE = textwrap.dedent('''\
    #!/usr/bin/env python3
    import sys

    host = sys.argv[1]
    port = sys.argv[2] if len(sys.argv) > 2 else 'noport'
    if host == '10.3.6.2':
        print('connection refused', flush=True)
        sys.exit(1)
    print('testCTF{%s_%s}' % (host, port), flush=True)
''')


def make_sploit(tmpdir, source=SPLOIT_SOURCE):
    path = os.path.join(tmpdir, 'sploit.py')
    with open(path, 'w') as f:
        f.write(source)
    return path


def make_args(sploit_path, service=None, service_mode='auto', **overrides):
    args = argparse.Namespace(
        sploit=sploit_path,
        service=service,
        service_mode=service_mode,
        interpreter=sys.executable,
        not_per_team=False,
        distribute=None,
        verbose_attacks=0,
        endless=False,
    )
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


def attack(args, targets, max_runtime=30):
    return [start_sploit.run_sploit(args, target, 1, max_runtime, FLAG_FORMAT)
            for target in targets]


def wait_for(predicate, timeout=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


def captured_flags():
    return {item['flag'] for item in start_sploit.flag_storage.pick_flags(1000)}


# 1. One exploit + one enemy.
def test_single_enemy():
    targets = build_targets(['10.3.1.2'], service='warung',
                            service_ports=FARM_CONFIG['SERVICE_PORTS'])
    assert targets == [Target(team='10.3.1.2', host='10.3.1.2', port=8080, service='warung')]

    with tempfile.TemporaryDirectory() as tmpdir:
        args = make_args(make_sploit(tmpdir), service='warung')
        results = attack(args, targets)

    assert [item.status for item in results] == [SUCCESS]
    assert results[0].target.endpoint == '10.3.1.2:8080'
    assert results[0].finished_at >= results[0].started_at
    assert wait_for(lambda: 'testCTF{10.3.1.2_8080}' in captured_flags())


# 2. One exploit + multiple enemies, all reachable.
def test_multiple_enemies():
    targets = build_targets(['10.3.1.2', '10.3.4.2'], service='8080')
    assert [item.endpoint for item in targets] == ['10.3.1.2:8080', '10.3.4.2:8080']

    with tempfile.TemporaryDirectory() as tmpdir:
        args = make_args(make_sploit(tmpdir), service='8080')
        results = attack(args, targets)

    assert [item.status for item in results] == [SUCCESS, SUCCESS]
    assert summarize(results) == {SUCCESS: 2}


# 3. One target fails, the rest still run.
def test_one_failing_target_does_not_stop_the_others():
    targets = build_targets(['10.3.1.2', '10.3.6.2', '10.3.4.2'], service='warung',
                            service_ports=FARM_CONFIG['SERVICE_PORTS'])

    with tempfile.TemporaryDirectory() as tmpdir:
        args = make_args(make_sploit(tmpdir), service='warung')
        results = attack(args, targets)

    by_host = {item.target.host: item for item in results}
    assert by_host['10.3.1.2'].status == SUCCESS
    assert by_host['10.3.4.2'].status == SUCCESS
    assert by_host['10.3.6.2'].status == FAILED
    assert 'exit code 1' in by_host['10.3.6.2'].error

    summary = format_summary(results)
    assert 'Successful: 2' in summary
    assert 'Failed:     1' in summary
    assert '10.3.6.2:8080 FAILED' in summary


# 4. Our own team is never attacked.
def test_self_team_excluded():
    targets = build_targets(FARM_CONFIG['TEAMS'], service='8080',
                            self_teams=FARM_CONFIG['SELF_TEAMS'])
    hosts = [item.host for item in targets]
    assert hosts == ['10.3.1.2', '10.3.6.2']
    assert '10.3.3.2' not in hosts

    # Named teams are excluded by name as well as by address.
    named = build_targets({'us': '10.3.3.2', 'them': '10.3.1.2'}, self_teams=['US'])
    assert [item.team for item in named] == ['them']


# 5. Invalid service/port is rejected before anything runs.
def test_invalid_service_rejected():
    for bad in ['nosuchservice', '0', '65536', '-1', 'ssh ', '   ']:
        try:
            build_targets(['10.3.1.2'], service=bad,
                          service_ports=FARM_CONFIG['SERVICE_PORTS'])
        except InvalidTargetError:
            continue
        raise AssertionError('service {!r} should have been rejected'.format(bad))

    # A port that is out of range in the config itself is rejected too.
    try:
        build_targets(['10.3.1.2'], service='broken', service_ports={'broken': '99999'})
        raise AssertionError('out-of-range configured port should have been rejected')
    except InvalidTargetError:
        pass

    # Malformed team entries are rejected instead of being attacked.
    for bad_teams in [['10.3.1.2:8080'], ['http://10.3.1.2'], [''], {'t': ''}]:
        try:
            build_targets(bad_teams, service='8080')
        except InvalidTargetError:
            continue
        raise AssertionError('teams {!r} should have been rejected'.format(bad_teams))


# 6. The same team/service combination is only attacked once.
def test_duplicate_targets_deduplicated():
    targets = build_targets(['10.3.1.2', '10.3.1.2', '10.3.4.2'], service='8080')
    assert [item.endpoint for item in targets] == ['10.3.1.2:8080', '10.3.4.2:8080']

    # Two team names pointing at the same address are also one target.
    aliased = build_targets({'a': '10.3.1.2', 'b': '10.3.1.2'}, service='8080')
    assert len(aliased) == 1


# 7. Empty enemy list.
def test_empty_team_list():
    assert build_targets([], service='8080') == []
    assert build_targets({}, service='8080') == []
    # Everyone excluded == nobody to attack, not a crash.
    assert build_targets(['10.3.3.2'], service='8080', self_teams=['10.3.3.2']) == []
    assert format_summary([]).startswith('Summary: 0 targets')


# 8. Targets come from the farm config, not from hardcoded values.
def test_targets_resolved_from_farm_config():
    args = make_args('sploit.py', service='notes')
    targets = start_sploit.get_targets(args, FARM_CONFIG, attack_no=1)

    assert [(item.team, item.host, item.port, item.service) for item in targets] == [
        ('10.3.1.2', '10.3.1.2', 9090, 'notes'),
        ('10.3.6.2', '10.3.6.2', 9090, 'notes'),
    ]

    # Changing the config changes the targets, with no client change.
    rotated = dict(FARM_CONFIG, TEAMS=['10.9.9.2'], SELF_TEAMS=[])
    assert [item.host for item in start_sploit.get_targets(args, rotated, 1)] == ['10.9.9.2']

    # A raw port needs no config entry at all.
    port_only = make_args('sploit.py', service='31337')
    assert start_sploit.get_targets(port_only, FARM_CONFIG, 1)[0].port == 31337

    # --distribute still splits the configured teams.
    split = make_args('sploit.py', service='notes', distribute=(1, 2))
    assert len(start_sploit.get_targets(split, FARM_CONFIG, 1)) <= len(targets)


# 9. Sploits written for the old client keep working.
def test_existing_sploit_contract_still_works():
    old_style = textwrap.dedent('''\
        #!/usr/bin/env python3
        import sys

        assert len(sys.argv) == 2, sys.argv
        print('testCTF{legacy_%s}' % sys.argv[1], flush=True)
    ''')

    targets = build_targets(['10.3.7.2'])
    assert targets[0].port is None
    assert targets[0].endpoint == '10.3.7.2'

    with tempfile.TemporaryDirectory() as tmpdir:
        args = make_args(make_sploit(tmpdir, old_style))
        results = attack(args, targets)

    assert results[0].status == SUCCESS
    assert wait_for(lambda: 'testCTF{legacy_10.3.7.2}' in captured_flags())

    # --not-per-team still runs a single instance.
    single = start_sploit.get_targets(make_args('sploit.py', not_per_team=True), FARM_CONFIG, 1)
    assert [item.host for item in single] == ['*']


# 10. Results and log lines identify the team and the service.
def test_result_lines_identify_team_and_service():
    target = Target(team='team-7', host='10.3.7.2', port=8080, service='warung')
    ok = AttackResult(target, SUCCESS, 100.0, 100.5)
    bad = AttackResult(target, TIMEOUT, 100.0, 105.0, 'ran out of time')

    assert format_result(ok) == '[+] team-7 10.3.7.2:8080  SUCCESS in 0.5s'
    assert format_result(bad) == '[-] team-7 10.3.7.2:8080  TIMEOUT  (ran out of time) in 5.0s'

    summary = format_summary([ok, bad])
    assert 'Successful: 1' in summary
    assert 'Failed:     1' in summary
    assert 'Skipped:    0' in summary
    assert 'team-7 10.3.7.2:8080 TIMEOUT: ran out of time' in summary

    assert summarize([ok, bad, AttackResult(target, SKIPPED, 1.0, 1.0)]) == {
        SUCCESS: 1, TIMEOUT: 1, SKIPPED: 1}


def test_service_resolution():
    assert resolve_service_port(None) == (None, None)
    assert resolve_service_port('warung', FARM_CONFIG['SERVICE_PORTS']) == ('warung', 8080)
    assert resolve_service_port('8080', FARM_CONFIG['SERVICE_PORTS']) == (None, 8080)
    assert resolve_service_port(' notes ', FARM_CONFIG['SERVICE_PORTS']) == ('notes', 9090)

    assert resolve_service_host(None) == (None, None)
    assert resolve_service_host('notes', IP_FARM_CONFIG['SERVICE_HOSTS']) == ('notes', 3)
    assert resolve_service_host('7', IP_FARM_CONFIG['SERVICE_HOSTS']) == (None, 7)


# IP mode: services differ by address, 10.3.<team>.<service>.
def test_ip_mode_rewrites_the_last_octet():
    ports, hosts = IP_FARM_CONFIG['SERVICE_PORTS'], IP_FARM_CONFIG['SERVICE_HOSTS']

    targets = build_targets(['10.3.1.2', '10.3.6.2'], service='notes',
                            service_ports=ports, service_hosts=hosts)
    assert [(item.team, item.host, item.port) for item in targets] == [
        ('10.3.1.2', '10.3.1.3', None),
        ('10.3.6.2', '10.3.6.3', None),
    ]
    # The team is still identifiable next to the rewritten host.
    assert targets[0].label == '10.3.1.2 10.3.1.3'

    # A raw octet needs no config entry, but must be asked for explicitly.
    raw = build_targets(['10.3.1.2'], service='4', mode=MODE_IP)
    assert raw[0].host == '10.3.1.4'

    # Port mode leaves the address alone; the two modes do not interfere.
    by_port = build_targets(['10.3.1.2'], service='warung',
                            service_ports=ports, service_hosts=hosts)
    assert (by_port[0].host, by_port[0].port) == ('10.3.1.2', 8080)

    assert apply_service_host('10.3.1.2', None) == '10.3.1.2'
    assert apply_service_host('*', 3) == '*'


# A service can be addressed by IP *and* port at once.
def test_service_can_use_both_address_and_port():
    targets = build_targets(['10.3.1.2'], service='api',
                            service_ports={'api': '8080'}, service_hosts={'api': '5'})
    assert targets[0].host == '10.3.1.5'
    assert targets[0].port == 8080
    assert targets[0].endpoint == '10.3.1.5:8080'


# Explicitly forcing a mode overrides what the config would have chosen.
def test_explicit_modes():
    ports, hosts = IP_FARM_CONFIG['SERVICE_PORTS'], IP_FARM_CONFIG['SERVICE_HOSTS']

    assert resolve_service('notes', MODE_IP, ports, hosts) == ('notes', None, 3)
    assert resolve_service('8080', MODE_PORT, ports, hosts) == (None, 8080, None)

    # "notes" is an IP-addressed service here, so port mode must reject it.
    for service, mode in [('notes', MODE_PORT), ('warung', MODE_IP)]:
        try:
            resolve_service(service, mode, ports, hosts)
        except InvalidTargetError:
            continue
        raise AssertionError('{!r} should have been rejected in {} mode'.format(service, mode))

    try:
        resolve_service('notes', 'sideways', ports, hosts)
        raise AssertionError('an unknown mode should have been rejected')
    except InvalidTargetError:
        pass


# IP mode still refuses to attack ourselves and rejects bad octets.
def test_ip_mode_safety():
    hosts = IP_FARM_CONFIG['SERVICE_HOSTS']

    # Self-exclusion matches the TEAM address, not the rewritten service host.
    targets = build_targets(FARM_CONFIG['TEAMS'], service='notes', service_hosts=hosts,
                            self_teams=FARM_CONFIG['SELF_TEAMS'])
    assert [item.host for item in targets] == ['10.3.1.3', '10.3.6.3']
    assert '10.3.3.3' not in [item.host for item in targets]

    for bad in ['0', '255', '256', '-1', 'nosuchservice']:
        try:
            build_targets(['10.3.1.2'], service=bad, mode=MODE_IP, service_hosts=hosts)
        except InvalidTargetError:
            continue
        raise AssertionError('octet {!r} should have been rejected'.format(bad))

    # A non-IPv4 team address cannot be rewritten.
    try:
        build_targets(['team1.ctf.local'], service='notes', mode=MODE_IP, service_hosts=hosts)
        raise AssertionError('a hostname team address should have been rejected in ip mode')
    except InvalidTargetError:
        pass

    # Two teams whose services collapse onto one host are still deduped.
    assert len(build_targets(['10.3.1.2', '10.3.1.9'], service='notes',
                             mode=MODE_IP, service_hosts=hosts)) == 1


# The mode reaches build_targets from the farm config through the CLI.
def test_ip_mode_from_farm_config():
    args = make_args('sploit.py', service='shop')
    targets = start_sploit.get_targets(args, IP_FARM_CONFIG, attack_no=1)

    assert [(item.team, item.host) for item in targets] == [
        ('10.3.1.2', '10.3.1.4'),
        ('10.3.6.2', '10.3.6.4'),
    ]

    forced = make_args('sploit.py', service='9', service_mode=MODE_IP)
    assert [item.host for item in start_sploit.get_targets(forced, IP_FARM_CONFIG, 1)] == [
        '10.3.1.9', '10.3.6.9']


# A sploit that hangs is killed and reported, not left running.
def test_timeout_is_reported():
    hanging = textwrap.dedent('''\
        #!/usr/bin/env python3
        import time

        time.sleep(30)
    ''')

    with tempfile.TemporaryDirectory() as tmpdir:
        args = make_args(make_sploit(tmpdir, hanging), service='8080')
        results = attack(args, build_targets(['10.3.8.2'], service='8080'), max_runtime=1)

    assert results[0].status == TIMEOUT
    assert results[0].duration >= 1


def test_spawn_failure_is_reported():
    args = make_args('sploit.py', service='8080',
                     interpreter='definitely-not-an-interpreter')
    try:
        results = attack(args, build_targets(['10.3.9.2'], service='8080'))
    finally:
        # run_sploit calls shutdown() when the very first attack cannot start.
        start_sploit.exit_event.clear()

    assert results[0].status == ERROR
    assert 'FileNotFoundError' in results[0].error


if __name__ == '__main__':
    failed = 0
    for name, func in sorted(globals().items()):
        if not name.startswith('test_') or not callable(func):
            continue
        try:
            func()
        except Exception as e:
            failed += 1
            print('FAIL {}: {!r}'.format(name, e))
        else:
            print('ok   {}'.format(name))
    print('\n{} failed'.format(failed) if failed else '\nall tests passed')
    sys.exit(1 if failed else 0)
