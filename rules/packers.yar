// Packer heuristics written for Sentinel. Packing is not malicious on its own,
// so these rules are low/medium severity: they make a file SUSPICIOUS, never MALICIOUS.
import "pe"

rule Packer_UPX
{
    meta:
        description = "Packed with UPX"
        severity = "medium"
    strings:
        $magic = "UPX!"
    condition:
        uint16(0) == 0x5A4D and
        ( for any i in (0 .. pe.number_of_sections - 1) : (pe.sections[i].name == "UPX0" or pe.sections[i].name == "UPX1")
          or $magic in (0 .. 1024) )
}
