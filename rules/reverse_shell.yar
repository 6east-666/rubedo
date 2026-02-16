rule Reverse_Shell_Strings
{
    meta:
        description = "Detects reverse shell patterns in binaries"
        author = "Scout"
        severity = "critical"

    strings:
        $bash_revshell = "/dev/tcp/" ascii
        $nc_shell1 = "nc -e /bin/" ascii
        $nc_shell2 = "ncat -e /bin/" ascii
        $python_rev = "socket.socket" ascii
        $python_shell = "subprocess.call" ascii
        $python_pty = "pty.spawn" ascii
        $perl_rev = "IO::Socket::INET" ascii
        $perl_exec = "exec(\"/bin/" ascii
        $ruby_rev = "TCPSocket" ascii
        $php_rev = "fsockopen" ascii
        $php_exec = "proc_open" ascii
        $mkfifo = "mkfifo" ascii
        $socat = "socat" ascii
        $elf_magic = { 7F 45 4C 46 }

    condition:
        $elf_magic at 0 and (
            $bash_revshell or
            any of ($nc_shell*) or
            ($python_rev and $python_pty) or
            ($perl_rev and $perl_exec) or
            ($mkfifo and $socat)
        )
}

rule Shell_Script_Reverse_Shell
{
    meta:
        description = "Shell script with reverse shell payload"
        author = "Scout"
        severity = "critical"

    strings:
        $shebang1 = "#!/bin/bash" ascii
        $shebang2 = "#!/bin/sh" ascii
        $rev1 = "/dev/tcp/" ascii
        $rev2 = "nc -e" ascii
        $rev3 = "bash -i >& /dev/tcp/" ascii
        $rev4 = "mkfifo /tmp/" ascii
        $rev5 = "0<&196;exec 196<>/dev/tcp/" ascii

    condition:
        any of ($shebang*) and any of ($rev*)
}
