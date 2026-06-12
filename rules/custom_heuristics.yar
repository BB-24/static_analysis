/*
   MARS Custom Heuristics Ruleset
   Tracks behavioral indicators and embedded execution strings.
*/

rule Suspicious_PowerShell_Execution {
    meta:
        description = "Detects embedded strings attempting to execute hidden or encoded PowerShell (LotL Tradecraft)"
        author = "MARS Analysis Pipeline"
    strings:
        $ps1 = "powershell" ascii wide nocase
        $arg1 = "-ExecutionPolicy Bypass" ascii wide nocase
        $arg2 = "-ep bypass" ascii wide nocase
        $arg3 = "-enc" ascii wide nocase
        $arg4 = "-EncodedCommand" ascii wide nocase
        $arg5 = "-WindowStyle Hidden" ascii wide nocase
        $arg6 = "-w hidden" ascii wide nocase
    condition:
        $ps1 and any of ($arg*)
}

rule Ransomware_ShadowCopy_Deletion {
    meta:
        description = "Detects vssadmin usage commonly used by ransomware to delete volume shadow copies"
        author = "MARS Analysis Pipeline"
    strings:
        $vss = "vssadmin" ascii wide nocase
        $del = "delete shadows" ascii wide nocase
        $all = "/all" ascii wide nocase
        $quiet = "/quiet" ascii wide nocase
    condition:
        all of them
}

rule Embedded_Crypto_Constants {
    meta:
        description = "Identifies hex constants associated with AES or RSA encryption initialization"
        author = "MARS Analysis Pipeline"
    strings:
        // AES Rijndael S-Box initialization signature
        $aes_sbox = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
    condition:
        $aes_sbox
}