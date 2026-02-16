rule UPX_Packed_ELF
{
    meta:
        description = "UPX-packed ELF binary — often used to hide malware"
        author = "Scout"
        severity = "medium"

    strings:
        $elf_magic = { 7F 45 4C 46 }
        $upx1 = "UPX!" ascii
        $upx2 = "UPX0" ascii
        $upx3 = "$Info: This file is packed with the UPX" ascii

    condition:
        $elf_magic at 0 and any of ($upx*)
}

rule Stripped_Static_ELF
{
    meta:
        description = "Statically linked stripped ELF — common in malware droppers"
        author = "Scout"
        severity = "low"
        note = "High false positive rate; context matters"

    strings:
        $elf_magic = { 7F 45 4C 46 }
        $no_dynamic = "statically linked" ascii

    condition:
        $elf_magic at 0 and $no_dynamic and filesize > 500KB and filesize < 20MB
}

rule ELF_Memfd_Create
{
    meta:
        description = "ELF binary using memfd_create — fileless execution technique"
        author = "Scout"
        severity = "high"

    strings:
        $elf_magic = { 7F 45 4C 46 }
        $memfd = "memfd_create" ascii
        $memfd2 = "MFD_CLOEXEC" ascii

    condition:
        $elf_magic at 0 and ($memfd or $memfd2)
}

rule ELF_Anti_Debug
{
    meta:
        description = "ELF with anti-debugging techniques"
        author = "Scout"
        severity = "medium"

    strings:
        $elf_magic = { 7F 45 4C 46 }
        $ptrace = "ptrace" ascii
        $tracerpid = "TracerPid" ascii
        $proc_status = "/proc/self/status" ascii
        $sigtrap = "SIGTRAP" ascii

    condition:
        $elf_magic at 0 and 2 of ($ptrace, $tracerpid, $proc_status, $sigtrap)
}
