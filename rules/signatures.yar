rule Suspicious_Process_Hijacking_APIs {
    meta:
        description = "Detects critical APIs often used for runtime process injection or hijacking (FR-STA-05)"
    strings:
        $a1 = "CreateRemoteThread" ascii fullword
        $a2 = "VirtualAllocEx" ascii fullword
        $a3 = "WriteProcessMemory" ascii fullword
        $a4 = "ShellExecute" ascii wide nocase
        $a5 = "WinExec" ascii fullword
        $a6 = "InternetOpen" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Packed_Binary_Indicators {
    meta:
        description = "Identifies structural or text layout traces of common packers (FR-STA-08)"
    strings:
        $upx1 = "UPX0" ascii fullword
        $upx2 = "UPX1" ascii fullword
        $themida = "Themida" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Anti_Debugging_Tradecraft {
    meta:
        description = "Detects explicit tactical tradecraft used to evade debuggers (FR-STA-08)"
    strings:
        $d1 = "IsDebuggerPresent" ascii fullword
        $d2 = "CheckRemoteDebuggerPresent" ascii fullword
        $d3 = "NtQueryInformationProcess" ascii fullword
    condition:
        uint16(0) == 0x5A4D and any of them
}