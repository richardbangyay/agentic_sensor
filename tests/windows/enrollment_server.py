"""Stands in for the lab's enrollment port (1515) in the Windows installer test.

Answers like Wazuh's authd: a key for the right password and group, an error otherwise. It writes one line per request
to the log file, without the password. The password comes in the environment variable ENROLL_PASSWORD, because the
agent under test keeps a list of running programs with their command lines.
Usage: enrollment_server.py CERT KEY GROUP LOG
"""

import os
import re
import socket
import ssl
import sys

cert, key, group, log = sys.argv[1:]
password = os.environ["ENROLL_PASSWORD"]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
with socket.create_server(("127.0.0.1", 1515)) as listener:
    while True:
        raw, _ = listener.accept()
        try:
            raw.settimeout(20)
            with context.wrap_socket(raw, server_side=True) as conn:
                request = conn.recv(4096).decode("utf-8", "replace")
                name = re.search(r"A:'([^']*)'", request)
                asked = re.search(r"G:'([^']*)'", request)
                right = request.startswith(f"OSSEC PASS: {password} OSSEC ")
                ok = bool(right and name and asked and asked[1] == group)
                reply = f"OSSEC K:'001 {name[1]} any {'ab' * 32}'\n" if ok else "ERROR: Invalid password\n"
                conn.sendall(reply.encode())
                line = f"password={'right' if right else 'wrong'} name={name and name[1]} group={asked and asked[1]}"
        except OSError as exc:
            line = f"connection failed: {exc}"
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
