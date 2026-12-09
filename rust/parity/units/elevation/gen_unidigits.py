"""Writes sr-elevation/src/unidigits.rs from Python's own unicodedata (what str.isdigit() / int() accept)."""
import sys, unicodedata as u
zeros, digit_only = [], []
for cp in range(0x110000):
    c = chr(cp)
    if c.isdigit():
        d = u.decimal(c, None)
        if d is None: digit_only.append(cp)
        elif d == 0: zeros.append(cp)
for cp in range(0x110000):
    c = chr(cp)
    if c.isdigit() and u.decimal(c, None) is not None:
        assert u.decimal(c) == cp - max(z for z in zeros if z <= cp)
with open(sys.argv[1], "w") as f:
    f.write(f"//! Generated from Python {sys.version.split()[0]} (unicodedata {u.unidata_version}) by rust/parity/units/elevation/gen_unidigits.py. Do not edit.\n")
    f.write("/// Code points with Numeric_Type=Decimal and value 0; each starts a run of ten digits.\n")
    f.write("pub const DECIMAL_ZEROS: &[u32] = &[%s];\n" % ", ".join(hex(z) for z in zeros))
    f.write("/// `str.isdigit()` is true but `int()` rejects: superscripts, circled digits and the like.\n")
    f.write("pub const DIGIT_ONLY: &[u32] = &[%s];\n" % ", ".join(hex(z) for z in digit_only))
print(len(zeros), len(digit_only))
