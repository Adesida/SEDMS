"""Resolve client addresses without trusting arbitrary forwarding headers."""

import ipaddress

from flask import current_app, request


def _trusted(address: str, trusted_entries: tuple[str, ...]) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    for entry in trusted_entries:
        try:
            if parsed in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            try:
                if parsed == ipaddress.ip_address(entry):
                    return True
            except ValueError:
                continue
    return False


def get_client_ip() -> str | None:
    """Use X-Forwarded-For only when REMOTE_ADDR is a configured trusted proxy."""
    remote = request.remote_addr
    if not remote:
        return None
    trusted = tuple(current_app.config.get("TRUSTED_PROXIES", ()))
    if not _trusted(remote, trusted):
        return remote

    forwarded = request.headers.get("X-Forwarded-For", "")
    chain = [item.strip() for item in forwarded.split(",") if item.strip()]
    if not chain:
        return remote
    # Walk from the proxy-facing end, discarding trusted proxy hops. The first
    # untrusted address is the client identity supplied by the trusted chain.
    for candidate in reversed(chain):
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            return remote
        if not _trusted(candidate, trusted):
            return candidate
    return chain[0]
