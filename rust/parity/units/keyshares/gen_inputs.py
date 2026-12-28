"""Real inputs for record --inputs: valid shares (from the Python lib), tampered text, edge combines."""
import json, random, sys
sys.path.insert(0, ".")
from libs.keyshares import split, encode_share

rnd = random.Random(7)
out = []
def b(bs): return {"$bytes": list(bs)}
def add(fn, *args): out.append({"fn": fn, "args": list(args)})

for _ in range(60):
    n = rnd.randint(2, 9); k = rnd.randint(2, n)
    secret = bytes(rnd.randrange(256) for _ in range(rnd.choice([1, 2, 16, 32, 33])))
    shares = split(secret, n, k)
    texts = [encode_share(x, y, k) for x, y in shares]
    for (x, y), t in zip(shares, texts):
        add("decode_share", t)
        add("decode_share", t.upper())
        add("decode_share", " " + t[:10] + "\n\t" + t[10:] + " ")
        add("encode_share", x, b(y), k)
        i = rnd.randrange(len(t)); c = rnd.choice("abcdefghijklmnopqrstuvwxyz234567-")
        add("decode_share", t[:i] + c + t[i + 1:])   # typo
        add("decode_share", t[:-1])                    # truncated
    pick = rnd.sample(shares, k)
    add("combine", [[x, b(y)] for x, y in pick])
    add("combine", [[x, b(y)] for x, y in shares])
    add("combine", [[x, b(y)] for x, y in pick[: k - 1]])                    # too few: wrong secret, no error
    add("combine", [[x, b(y)] for x, y in pick] + [[pick[0][0], b(pick[0][1])]])  # duplicate x
    add("combine", [[x, b(y[:-1] if j == 0 else y)] for j, (x, y) in enumerate(pick)])  # lengths differ
    add("combine", [[0, b(pick[0][1])], [pick[1][0], b(pick[1][1])]])
    add("combine", [[256, b(pick[0][1])], [pick[1][0], b(pick[1][1])]])
add("combine", []); add("combine", [[1, b(b"a")]])
add("encode_share", 1, b(b""), 2); add("encode_share", 255, b(bytes(range(7))), 255)
for t in ["", "srk1", "srk1-2-1-aa-00000000", "SRK1-2-1-ME-12345678", "srk1-2-1-me-xxxxxxxx", "srk1-+2-1-me-" ]:
    add("decode_share", t)
for l in out: print(json.dumps(l))
