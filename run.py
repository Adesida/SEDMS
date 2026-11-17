"""Local entry point for the SEDMS Flask application."""

import socket

from app import create_app

app = create_app()


def ensure_port_available(host: str, port: int) -> None:
    """Reject a duplicate local runner instead of sharing a development port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        # Windows otherwise permits SO_REUSEADDR to share an active listener.
        exclusive_option = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive_option is not None:
            probe.setsockopt(socket.SOL_SOCKET, exclusive_option, 1)
        try:
            probe.bind((host, port))
        except OSError as exc:
            raise SystemExit(
                f"SEDMS cannot start: {host}:{port} is already occupied or unavailable. "
                "Stop the existing listener before starting another SEDMS server."
            ) from exc


if __name__ == "__main__":
    ensure_port_available("127.0.0.1", 5000)
    app.run(host="127.0.0.1", port=5000, debug=False)
