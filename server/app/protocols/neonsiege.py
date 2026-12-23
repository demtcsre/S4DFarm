import logging
import re

import requests

from models import FlagStatus, SubmitResult

logger = logging.getLogger(__name__)

TIMEOUT = 10

# NeonSiege returns one verdict per submitted flag, e.g.
#   {"submitFlagResults": [{"valid": false, "status": "STATUS_WRONG"}]}
# Verdicts are matched against known markers as whole words, so 'own' does not
# match 'down'; anything unrecognized is treated as QUEUED and retried later.
REJECTED_MARKERS = [
    'wrong', 'bad', 'invalid', 'expired', 'duplicate', 'own', 'old',
    'unknown', 'not found', 'too old', 'already',
]
ACCEPTED_EXACT = {
    'ok', 'valid', 'status_ok', 'status_accepted',
}


def _classify(result):
    if isinstance(result, dict):
        if result.get('valid') is True:
            return FlagStatus.ACCEPTED

        status = str(result.get('status', '')).lower()
        if not status:
            logger.warning('Unknown checksystem verdict: %r', result)
            return FlagStatus.QUEUED

        words = ' '.join(re.findall(r'[a-z]+', status))
        if any(f' {marker} ' in f' {words} ' for marker in REJECTED_MARKERS):
            return FlagStatus.REJECTED
        if status in ACCEPTED_EXACT or 'accepted' in status or 'congrat' in status:
            return FlagStatus.ACCEPTED

        logger.warning('Unknown checksystem verdict (will be resent): %s', status)
    else:
        logger.warning('Malformed checksystem verdict: %r', result)

    return FlagStatus.QUEUED


def submit_flags(flags, config):
    api_key = config.get('SYSTEM_API_KEY', '')
    if not api_key:
        message = 'TEAM_API_KEY is not set in the environment; flags cannot be submitted'
        logger.error(message)
        for item in flags:
            yield SubmitResult(item.flag, FlagStatus.QUEUED, message)
        return

    headers = {'Authorization': 'Bearer ' + api_key}
    payload = {'flags': [item.flag for item in flags]}

    try:
        r = requests.post(config['SYSTEM_URL'], headers=headers, json=payload,
                          timeout=TIMEOUT)
    except requests.exceptions.RequestException as e:
        logger.error('Failed to submit flags: %r', e)
        for item in flags:
            yield SubmitResult(item.flag, FlagStatus.QUEUED, repr(e))
        return

    if r.status_code in (401, 403):
        message = 'Unauthorized, check TEAM_API_KEY: {}'.format(r.text)
        logger.error(message)
        for item in flags:
            yield SubmitResult(item.flag, FlagStatus.QUEUED, message)
        return

    if r.status_code != 200:
        message = 'Checksystem HTTP {}: {}'.format(r.status_code, r.text)
        logger.warning(message)
        for item in flags:
            yield SubmitResult(item.flag, FlagStatus.QUEUED, message)
        return

    try:
        data = r.json()
    except ValueError as e:
        logger.error('Checksystem returned non-JSON response: %r', e)
        for item in flags:
            yield SubmitResult(item.flag, FlagStatus.QUEUED, 'bad json')
        return

    results = data.get('submitFlagResults', [])
    if len(results) > len(flags):
        logger.warning('Checksystem returned more verdicts (%d) than flags (%d)',
                       len(results), len(flags))

    for index, item in enumerate(flags):
        if index < len(results):
            status = _classify(results[index])
            response = repr(results[index])
        else:
            # Missing result for this flag: retry on the next tick.
            status = FlagStatus.QUEUED
            response = 'no verdict for this flag'
        yield SubmitResult(item.flag, status, response)
