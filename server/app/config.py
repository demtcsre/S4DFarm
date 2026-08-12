import os

# .env overrides for the lists/maps below. Anything set there wins over the
# fallback and only changes on `docker compose up -d farm celery`; the fallbacks
# hot-reload on save, so prefer editing those mid-competition.
def _env_list(name):
    # "10.3.1.2,10.3.3.2" -> ['10.3.1.2', '10.3.3.2']
    return [item.strip() for item in os.getenv(name, '').split(',') if item.strip()]

def _env_map(name):
    # "warung=8080,notes=9090" -> {'warung': '8080', 'notes': '9090'}
    pairs = (item.split('=', 1) for item in os.getenv(name, '').split(',') if '=' in item)
    return {key.strip(): value.strip() for key, value in pairs}

def _get_teams():
    # TEAMS is a list of SERVICE IPs to attack (each IP = one team/service),
    # e.g. ['10.3.1.2', '10.3.3.2'].
    #
    # How to rotate IPs mid-competition:
    #   1) Edit the TEAMS list below (or the fallback list) and save the file.
    #      config.py is volume-mounted into the farm container and re-read on
    #      change, so this applies WITHOUT a restart.
    #   2) If TEAMS_IPS is set in .env it takes precedence over the list below.
    # Warmup fallback: one service IP per team.
    return _env_list('TEAMS_IPS') or [
        '10.3.1.2',
        '10.3.3.2',
        '10.3.6.2',
        '10.3.4.2',
        '10.3.7.2',
        '10.3.8.2',
        '10.3.5.2',
    ]

def _get_self_teams():
    # Our own team's IP(s)/name(s), e.g. ['10.3.2.2']. The farm client drops
    # these from the target list, so a sploit is never run against ourselves.
    # Matched against both the team name and its address. Override: SELF_TEAM_IPS.
    return _env_list('SELF_TEAM_IPS') or []

def _get_service_ports():
    # Services that share the team IP and differ by PORT: name -> port.
    # Sploits select one with `--service <name>`. Override: SERVICES_PORTS.
    return _env_map('SERVICES_PORTS') or {
        'warung': '8080',
        'notes':  '9090',
        'shop':   '3000',
    }

def _get_service_hosts():
    # Services that differ by ADDRESS instead: name -> last octet of that
    # service's IP. For CTFs laid out as 10.3.X.Y (X = team, Y = service), so
    # team '10.3.1.2' + {'notes': '3'} -> 10.3.1.3.
    #
    # Leave empty when services differ by port (see above). A name may appear in
    # both maps, and then the address AND the port come from the config.
    # Override: SERVICES_HOSTS.
    return _env_map('SERVICES_HOSTS') or {}

CONFIG = {
    'DEBUG': os.getenv('DEBUG') == '1',

    'TEAMS': _get_teams(),
    'SELF_TEAMS': _get_self_teams(),
    'SERVICE_PORTS': _get_service_ports(),
    'SERVICE_HOSTS': _get_service_hosts(),
    'FLAG_FORMAT': r'polriCTF26\{[^}]+}',

    # 'SYSTEM_PROTOCOL': 'ructf_http',
    # 'SYSTEM_URL': 'http://monitor.ructfe.org/flags',
    # 'SYSTEM_TOKEN': '275_17fc104dd58d429ec11b4a5e82041cd2',

    'SYSTEM_PROTOCOL': 'neonsiege',
    'SYSTEM_URL': 'https://neonsiege.siberlab.id/api/v1/flags',
    'SYSTEM_API_KEY': os.getenv('TEAM_API_KEY', ''),

    # The server will submit not more than SUBMIT_FLAG_LIMIT flags
    # every SUBMIT_PERIOD seconds. Flags received more than
    # FLAG_LIFETIME seconds ago will be skipped.
    # NeonSiege flags expire after 5 rounds; adjust FLAG_LIFETIME to
    # 5 * round_duration if the round length differs from 60 seconds.
    'SUBMIT_FLAG_LIMIT': 100,
    'SUBMIT_PERIOD': 2,
    'FLAG_LIFETIME': 5 * 60,

    # VOLGA: Don't make more than INFO_FLAG_LIMIT requests to get flag info,
    # usually should be more than SUBMIT_FLAG_LIMIT
    # 'INFO_FLAG_LIMIT': 10,

    # Web interface / API password. Empty string disables auth entirely
    # (the farm is only reachable on the local network).
    'SERVER_PASSWORD': os.getenv('SERVER_PASSWORD') or '',

    # For all time-related operations
    'TIMEZONE': 'Asia/Jakarta',
}
