"""The EICAR test file, built at runtime from parts so no source file in the repo is itself
a signature hit for Windows Defender (spec §4, §14)."""

_PARTS = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-", "TEST-FILE!$H+H*")


def eicar_bytes() -> bytes:
    return "".join(_PARTS).encode("ascii")
