rule Zig_Compiled_Binary
{
    meta:
        description = "Detects binaries compiled with the Zig compiler (VoidLink indicator)"
        author = "Scout"
        severity = "high"
        reference = "https://thehackernews.com/2026/02/uat-9921-deploys-voidlink-malware-to.html"

    strings:
        $zig1 = "zig" ascii nocase
        $zig2 = "ziglang" ascii nocase
        $zig3 = "std.zig" ascii
        $zig4 = "build.zig" ascii
        $zig5 = "zig-linux" ascii
        $zig_panic = "panic: " ascii
        $zig_allocator = "std.mem.Allocator" ascii
        $elf_magic = { 7F 45 4C 46 }

    condition:
        $elf_magic at 0 and (any of ($zig*)) and filesize < 20MB
}

rule Zig_Binary_In_Temp
{
    meta:
        description = "Zig binary found in temporary directory — high VoidLink risk"
        author = "Scout"
        severity = "critical"

    strings:
        $zig1 = "ziglang" ascii nocase
        $zig2 = "std.zig" ascii
        $elf_magic = { 7F 45 4C 46 }

    condition:
        $elf_magic at 0 and any of ($zig*) and filesize < 20MB
}
