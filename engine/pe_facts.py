"""Readable PE facts via pefile (spec §5.4 part 2). Used as labels, evidence and UI facts."""
from __future__ import annotations

import datetime as dt
import math
from collections import Counter

import pefile

SUSPICIOUS_IMPORTS = {
    "VirtualAllocEx": "Allocates memory in other processes",
    "WriteProcessMemory": "Writes into other processes' memory",
    "CreateRemoteThread": "Starts threads inside other processes",
    "NtUnmapViewOfSection": "Can hollow out another process",
    "SetWindowsHookExA": "Hooks keyboard/mouse input",
    "SetWindowsHookExW": "Hooks keyboard/mouse input",
    "GetAsyncKeyState": "Reads key presses",
    "URLDownloadToFileA": "Downloads files from the internet",
    "URLDownloadToFileW": "Downloads files from the internet",
    "InternetOpenUrlA": "Opens internet URLs",
    "InternetOpenUrlW": "Opens internet URLs",
    "WinExec": "Runs other programs",
    "ShellExecuteA": "Runs other programs",
    "ShellExecuteW": "Runs other programs",
    "IsDebuggerPresent": "Checks for a debugger",
    "CheckRemoteDebuggerPresent": "Checks for a debugger",
    "CryptEncrypt": "Encrypts data",
    "CryptAcquireContextA": "Uses Windows crypto APIs",
    "CryptAcquireContextW": "Uses Windows crypto APIs",
    "AdjustTokenPrivileges": "Changes its own privileges",
    "RegSetValueExA": "Writes to the registry",
    "RegSetValueExW": "Writes to the registry",
}

KNOWN_SECTIONS = {".text", ".data", ".rdata", ".rsrc", ".reloc", ".pdata", ".idata", ".edata",
                  ".bss", ".tls", ".CRT", ".didat", ".gfids", ".00cfg", ".xdata", "CODE", "DATA", "BSS"}
HIGH_ENTROPY = 7.2


def is_pe(bytez: bytes) -> bool:
    """MZ header + a PE header that pefile accepts."""
    if len(bytez) < 64 or bytez[:2] != b"MZ":
        return False
    try:
        pefile.PE(data=bytez, fast_load=True).close()
        return True
    except pefile.PEFormatError:
        return False


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def file_type(bytez: bytes, pe: pefile.PE | None) -> str:
    if pe is None:
        head = bytez[:8]
        if head.startswith(b"%PDF"):
            return "PDF document"
        if head.startswith(b"PK\x03\x04"):
            return "ZIP archive"
        if head.startswith(b"\x7fELF"):
            return "ELF binary"
        try:
            bytez[:4096].decode("utf-8")
            return "Text file"
        except UnicodeDecodeError:
            return "Data file"
    machine = pe.FILE_HEADER.Machine
    bits = "64-bit" if machine == 0x8664 or machine == 0xAA64 else "32-bit"
    kind = "DLL" if pe.is_dll() else "executable"
    clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14] if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14 else None
    dotnet = " (.NET)" if clr is not None and clr.VirtualAddress else ""
    return f"Windows {kind}, {bits}{dotnet}"


def pe_facts(bytez: bytes) -> dict:
    """Everything the UI and the analyst need, as plain JSON. Safe on non-PE input."""
    try:
        pe = pefile.PE(data=bytez)
    except pefile.PEFormatError:
        return {"is_pe": False, "file_type": file_type(bytez, None), "signals": [], "signed": None}

    facts: dict = {"is_pe": True, "file_type": file_type(bytez, pe)}
    signals: list[dict] = []  # {"key", "label", "group"} — group matches a thrember feature group

    # imports
    imports: list[str] = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        for imp in entry.imports:
            if imp.name:
                imports.append(imp.name.decode(errors="replace"))
    facts["import_count"] = len(imports)
    hits = sorted({name for name in imports if name in SUSPICIOUS_IMPORTS})
    facts["suspicious_imports"] = hits
    for name in hits:
        signals.append({"key": f"import:{name}", "label": f"{SUSPICIOUS_IMPORTS[name]} ({name})",
                        "group": "imports"})
    if len(imports) < 5:
        signals.append({"key": "few_imports", "label": f"Very few imports ({len(imports)}), typical of packed code",
                        "group": "imports"})

    # sections
    sections = []
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_section = None
    unusual: list[str] = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode(errors="replace")
        ent = round(s.get_entropy(), 2)
        sections.append({"name": name, "entropy": ent, "size": s.SizeOfRawData})
        if s.contains_rva(ep):
            ep_section = name
        if ent > HIGH_ENTROPY:
            signals.append({"key": f"entropy:{name}", "label": f"High entropy in section {name or '(unnamed)'} ({ent}), likely packed or encrypted",
                            "group": "section"})
        if name.upper().startswith("UPX"):
            signals.append({"key": f"upx:{name}", "label": f"UPX packer section {name}", "group": "section"})
        elif name and name not in KNOWN_SECTIONS:
            unusual.append(name)
    if unusual:
        shown = ", ".join(unusual[:3]) + ("…" if len(unusual) > 3 else "")
        signals.append({"key": "secnames", "label": f"Unusual section names ({shown})", "group": "section"})
    facts["sections"] = sections
    facts["entry_section"] = ep_section
    if ep_section is not None and ep_section not in (".text", "CODE", ".code"):
        signals.append({"key": "ep_outside_text", "label": f"Entry point is in {ep_section or '(unnamed)'}, not .text",
                        "group": "header"})

    # signature (security directory non-empty)
    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4] if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4 else None
    signed = bool(sec_dir and sec_dir.VirtualAddress and sec_dir.Size)
    facts["signed"] = signed
    signals.append({"key": "signed" if signed else "unsigned",
                    "label": "Has an Authenticode signature" if signed else "No digital signature",
                    "group": "authenticode"})

    # timestamp
    ts = pe.FILE_HEADER.TimeDateStamp
    try:
        when = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
        facts["compiled_at"] = when.isoformat()
        if when > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1):
            signals.append({"key": "ts_future", "label": "Compile time is in the future", "group": "header"})
        elif when.year < 2000 and ts != 0:
            signals.append({"key": "ts_old", "label": f"Compile time is implausibly old ({when.year})", "group": "header"})
    except (OverflowError, OSError, ValueError):
        facts["compiled_at"] = None

    facts["file_entropy"] = round(entropy(bytez[: 4 * 1024 * 1024]), 2)
    facts["signals"] = signals
    pe.close()
    return facts
