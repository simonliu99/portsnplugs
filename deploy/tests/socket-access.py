"""Exercise the same Unix socket from two independent Linux identities."""

import errno
import json
import os
import socket
import stat
import sys

from deploy.runtime import SOCKET_DIR, SOCKET_PATH, UnixConnection
from hub.auth.http import canonical_origin

identity, origin = sys.argv[1:]
groups = os.getgroups()
if identity == "staff":
    assert (os.geteuid(), os.getegid()) == (10002, 21002)
    assert set(groups) - {21002} == {21001}
    directory = SOCKET_DIR.stat()
    assert (directory.st_uid, directory.st_gid, stat.S_IMODE(directory.st_mode)) == (10001, 21001, 0o2710)
    assert os.access(SOCKET_DIR, os.X_OK)
    assert not os.access(SOCKET_DIR, os.R_OK)
    assert not os.access(SOCKET_DIR, os.W_OK)
    entry = SOCKET_PATH.lstat()
    assert stat.S_ISSOCK(entry.st_mode)
    assert (entry.st_uid, entry.st_gid, stat.S_IMODE(entry.st_mode)) == (10001, 21001, 0o660)
    connection = UnixConnection("127.0.0.1", timeout=2)
    try:
        connection.request("GET", "/readyz", headers={"Host": canonical_origin(origin).authority})
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read(128)) == {"status": "ready"}
    finally:
        connection.close()
elif identity == "outsider":
    assert (os.geteuid(), os.getegid()) == (10003, 21003)
    assert set(groups) <= {21003}
    assert not os.access(SOCKET_DIR, os.X_OK)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(2)
        try:
            client.connect(os.fspath(SOCKET_PATH))
        except OSError as error:
            assert error.errno == errno.EACCES, error
        else:
            raise AssertionError("Unrelated Linux identity connected to the protected staff socket")
else:
    raise ValueError(f"Unknown test identity {identity!r}")
