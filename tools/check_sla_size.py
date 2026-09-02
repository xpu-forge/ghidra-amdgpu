#!/usr/bin/env python3
"""Refuse a grammar Ghidra cannot load.

Ghidra's .sla decoder reads the file through a buffer capped at 16 MiB of
UNCOMPRESSED stream.  Past that it stops mid-stream and the language fails to
load with a decode error whose text varies with where it happened to stop:

    ghidra.program.model.pcode.DecoderException: Decoding error:
        Attribute line is not present            (or)
        Expecting signed integer attribute       (or)
        Expecting element close

None of that is reported by the compiler: `sleigh -l -e` exits 0 and prints no
warning, and the .sla on disk looks fine -- it is only ~1.2 MiB, because it is
deflate-compressed.  The limit applies to the inflated size, which for this
module is roughly fourteen times larger.

Two SLEIGH constructs blow the budget out of proportion to what they buy, and
both were hit while writing the memory grammar:

  * naming two large `attach names` fields in ONE constructor.  The compiler
    enumerates their cross product: `offset0:N offset1:M` written as a single
    constructor over two 256-entry lists cost 2.7 MiB, and the SMEM third
    operand written as three constructors over a 128-entry list cost 17 MiB.
    Both are cheap when the pieces are separate sub-tables that are then
    concatenated.
  * referencing a decimal `attach names` list at all: the 65536-entry list
    behind the DS `offset:` operand is 2.7 MiB on its own.  That one is
    unavoidable -- Ghidra does not honour SLEIGH's `dec` token attribute, so
    decimal operands can only come from an attached name.

Run after `sleigh -e`; exits non-zero if any .sla would fail to load.
"""
import glob
import os
import sys
import zlib

LIMIT = 16 * 1024 * 1024
# $AMDGPU_LANG points the gate at a build tree other than the checkout's own.
LANG = os.environ.get("AMDGPU_LANG") or os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "languages")
)


def uncompressed(path):
    # .sla is "sla" + a version byte, then a raw zlib stream
    return len(zlib.decompressobj().decompress(open(path, "rb").read()[4:]))


def main():
    files = sorted(glob.glob(os.path.join(LANG, "*.sla")))
    if not files:
        print("no .sla files in %s -- run sleigh -e first" % LANG, file=sys.stderr)
        return 2
    bad = 0
    for f in files:
        u = uncompressed(f)
        over = u > LIMIT
        bad |= over
        print(
            "%-24s %10d bytes uncompressed  %6.2f MiB  %s"
            % (
                os.path.basename(f),
                u,
                u / 1048576.0,
                (
                    "OVER the 16 MiB limit by %d" % (u - LIMIT)
                    if over
                    else "ok (%.0f%% of budget)" % (100.0 * u / LIMIT)
                ),
            )
        )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
