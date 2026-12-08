"""Exclusive, file-based coordination for a single benign evaluation attempt."""
import json
import os
import tempfile
import time

POLL_SECONDS = 0.1
OBSERVER_TIMEOUT = 90
READY_TIMEOUT = 15
RELEASE_TIMEOUT = 30
SEND_OFFSET = 2
LAUNCH_GRACE = 2


def publish(directory, name, payload):
    """Expose complete JSON in one step and reject an existing destination."""
    with tempfile.NamedTemporaryFile(mode='w', dir=directory) as stream:
        json.dump(payload, stream, indent=2, allow_nan=False)
        stream.write('\n')
        stream.flush()
        # The sender runs as root and the observer reads its messages unprivileged.
        os.fchmod(stream.fileno(), 0o644)
        os.link(stream.name, directory / name)


def read(directory, name):
    try:
        value = json.loads((directory / name).read_text())
    except FileNotFoundError:
        return None
    except (ValueError, UnicodeError) as exc:
        raise ValueError(f'malformed {name}') from exc
    if not isinstance(value, dict):
        raise ValueError(f'malformed {name}')
    return value


def check_peer(directory, peer, attempt_id=None):
    failure = read(directory, 'failure.json' if peer == 'observer' else 'sender-failure.json')
    if failure is not None:
        if peer == 'sender':
            require_attempt(failure, 'sender-failure.json', attempt_id)
        raise RuntimeError(f"{peer} failed: {failure.get('reason', 'unknown error')}")


def require_attempt(message, name, attempt_id):
    if message.get('attempt_id') != attempt_id:
        raise ValueError(f'{name} does not match the current attempt')
    return message


def wait_for(directory, name, deadline, peer, timeout_reason, attempt_id=None):
    while (remaining := deadline - time.monotonic()) > 0:
        check_peer(directory, peer, attempt_id)
        message = read(directory, name)
        if message is not None:
            return require_attempt(message, name, attempt_id) if attempt_id else message
        time.sleep(min(POLL_SECONDS, remaining))
    raise TimeoutError(timeout_reason)
