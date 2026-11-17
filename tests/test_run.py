import socket

import pytest

from run import ensure_port_available


def test_normal_runner_refuses_to_share_an_occupied_port():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        host, port = listener.getsockname()

        with pytest.raises(SystemExit, match="already occupied or unavailable"):
            ensure_port_available(host, port)
    finally:
        listener.close()
