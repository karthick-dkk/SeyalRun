"""Password and script over ONE stdin, for `sudo -S` — without bash ever running the password.

`sudo -k -S -p '' bash -s` with "<password>\\n<script>" on stdin is only safe while sudo
really reads the first line. Under a NOPASSWD rule it never does: the password line then
reaches bash as the first line of the script and is executed as a command (and shows up
in the run's output). `-k` only covers the cached-timestamp case.

So sudo does not start the script's interpreter. It starts a reader that takes stdin a
line at a time into a variable — data, never run — until the line equal to a one-time
random sentinel, and only then execs the bash that reads the script:

    sudo -k -S -p '' bash -c '<reader>' <sentinel> [args]     stdin: <password>\\n<sentinel>\\n<script>

- sudo asked for the password: it consumed line 1; the reader sees the sentinel at once.
- sudo did not ask (NOPASSWD): the reader swallows the password line, then the sentinel.

Either way the script's interpreter starts with stdin positioned on the script's first
byte (`read` takes a pipe one byte at a time, so nothing past the sentinel is consumed).
No sentinel before EOF: nothing runs, exit 97. The Rust port builds the same command
(exec/ssh.rs: sudo_guard).

Dependency-free so tests can load it by path.
"""

from __future__ import annotations

import secrets

# $0 is the sentinel, "$@" the script's own arguments.
READER = 'while IFS= read -r l; do [ "$l" = "$0" ] && exec bash -s -- "$@"; done; exit 97'


def new_sentinel() -> str:
    """Unguessable, so no password (or line of a multi-line one) can equal it."""
    return secrets.token_hex(16)


def sudo_guard(sentinel: str, args: str = "") -> str:
    """The command sudo runs in place of ``bash -s -- <args>`` (``args`` already shell-quoted)."""
    return f"bash -c '{READER}' {sentinel} {args}".rstrip()


def guarded_stdin(password: str, sentinel: str, script: str) -> str:
    return f"{password}\n{sentinel}\n{script}"
