"""Record CPython's UnicodeDecodeError texts for `bytes.decode()` (strict UTF-8), as the
ansible_playbook executor raises them on a non-UTF-8 output line (`line.decode()`).

  python automation_exec_b2_pyerr_gen.py > automation_exec_b2_utf8.jsonl
"""

import json
import random

R = random.Random(7)
INTERESTING = [0x00, 0x0A, 0x41, 0x7F, 0x80, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xE1, 0xEC, 0xED, 0xEE,
               0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xF7, 0xF8, 0xFB, 0xFC, 0xFE, 0xFF, 0x90, 0xA0, 0x9F]

cases = [b"", b"ok\n", b"\xff\n", b"abc\xe2\x82\n", b"\xe2\x82", b"\xf0\x9f\x98", b"\xed\xa0\x80\n",
         b"\xe0\x80\x80", b"\xf4\x90\x80\x80", b"caf\xc3\xa9\n", b"\xc3", b"\xc3(\n"]
for _ in range(1500):
    n = R.randint(1, 8)
    b = bytes(R.choice(INTERESTING) if R.random() < 0.7 else R.randint(0, 255) for _ in range(n))
    if R.random() < 0.5:
        b = b"x" * R.randint(0, 3) + b
    if R.random() < 0.5:
        b = b + b"\n"
    cases.append(b)
for b in cases:
    try:
        b.decode()
        err = None
    except UnicodeDecodeError as e:
        err = str(e)
    print(json.dumps({"hex": b.hex(), "err": err}))
