/*
    Custom YARA Rules for Virus & Malware Detection System
    =======================================================
    
    Add your custom rules here. The scanner will automatically
    load and compile these rules at startup.
    
    Rule Severity Levels:
    - critical: Known malware or extremely dangerous
    - high: Likely malicious behavior
    - medium: Suspicious patterns
    - low: Minor concerns
*/

rule EICAR_Test_File {
    meta:
        description = "EICAR Anti-Virus Test File"
        severity = "critical"
        reference = "https://www.eicar.org/"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Suspicious_PowerShell_Download {
    meta:
        description = "Detects PowerShell download cradles"
        severity = "high"
    strings:
        $ps1 = "IEX" ascii wide nocase
        $ps2 = "Invoke-Expression" ascii wide nocase
        $ps3 = "DownloadString" ascii wide nocase
        $ps4 = "DownloadFile" ascii wide nocase
        $ps5 = "WebClient" ascii wide nocase
        $ps6 = "Net.WebClient" ascii wide nocase
        $ps7 = "Start-BitsTransfer" ascii wide nocase
        $ps8 = "Invoke-WebRequest" ascii wide nocase
    condition:
        2 of them
}

rule Suspicious_CMD_Commands {
    meta:
        description = "Detects suspicious CMD command patterns"
        severity = "medium"
    strings:
        $cmd1 = "cmd /c" ascii wide nocase
        $cmd2 = "cmd.exe /c" ascii wide nocase
        $cmd3 = "cmd /k" ascii wide nocase
        $cmd4 = "powershell -e" ascii wide nocase
        $cmd5 = "powershell -enc" ascii wide nocase
        $cmd6 = "powershell -nop" ascii wide nocase
        $cmd7 = "powershell -w hidden" ascii wide nocase
    condition:
        2 of them
}

rule Potential_Dropper {
    meta:
        description = "Detects potential malware dropper behavior"
        severity = "high"
    strings:
        $drop1 = "CreateFile" ascii wide
        $drop2 = "WriteFile" ascii wide
        $drop3 = "CreateProcess" ascii wide
        $drop4 = "WinExec" ascii wide
        $drop5 = "ShellExecute" ascii wide
        $temp1 = "%TEMP%" ascii wide
        $temp2 = "\\Temp\\" ascii wide nocase
        $temp3 = "\\AppData\\Local\\Temp" ascii wide nocase
    condition:
        2 of ($drop*) and 1 of ($temp*)
}

rule Suspicious_Registry_Persistence {
    meta:
        description = "Detects registry-based persistence mechanisms"
        severity = "high"
    strings:
        $reg1 = "CurrentVersion\\Run" ascii wide nocase
        $reg2 = "CurrentVersion\\RunOnce" ascii wide nocase
        $reg3 = "CurrentVersion\\RunServices" ascii wide nocase
        $reg4 = "Policies\\Explorer\\Run" ascii wide nocase
        $reg5 = "RegSetValueEx" ascii wide
        $reg6 = "RegCreateKey" ascii wide
    condition:
        1 of ($reg1, $reg2, $reg3, $reg4) and 1 of ($reg5, $reg6)
}

rule Potential_Cryptominer {
    meta:
        description = "Detects potential cryptocurrency mining malware"
        severity = "high"
    strings:
        $miner1 = "stratum+tcp://" ascii wide nocase
        $miner2 = "stratum+ssl://" ascii wide nocase
        $miner3 = "pool.minergate" ascii wide nocase
        $miner4 = "xmrpool" ascii wide nocase
        $miner5 = "moneropool" ascii wide nocase
        $miner6 = "nicehash" ascii wide nocase
        $miner7 = "cryptonight" ascii wide nocase
        $miner8 = "hashrate" ascii wide nocase
        $wallet = /[45][0-9A-Za-z]{94}/ ascii  // Monero wallet pattern
    condition:
        2 of them or $wallet
}

rule Suspicious_Process_Injection {
    meta:
        description = "Detects process injection techniques"
        severity = "critical"
    strings:
        $inj1 = "VirtualAllocEx" ascii wide
        $inj2 = "WriteProcessMemory" ascii wide
        $inj3 = "CreateRemoteThread" ascii wide
        $inj4 = "NtCreateThreadEx" ascii wide
        $inj5 = "RtlCreateUserThread" ascii wide
        $inj6 = "SetThreadContext" ascii wide
        $inj7 = "QueueUserAPC" ascii wide
    condition:
        3 of them
}

rule Potential_Ransomware {
    meta:
        description = "Detects potential ransomware behavior"
        severity = "critical"
    strings:
        $ransom1 = "CryptEncrypt" ascii wide
        $ransom2 = "CryptDecrypt" ascii wide
        $ransom3 = "CryptGenKey" ascii wide
        $ransom4 = "CryptAcquireContext" ascii wide
        $ext1 = ".encrypted" ascii wide nocase
        $ext2 = ".locked" ascii wide nocase
        $ext3 = ".crypto" ascii wide nocase
        $msg1 = "bitcoin" ascii wide nocase
        $msg2 = "ransom" ascii wide nocase
        $msg3 = "decrypt" ascii wide nocase
        $msg4 = "pay" ascii wide nocase
    condition:
        2 of ($ransom*) and (1 of ($ext*) or 2 of ($msg*))
}

rule Suspicious_Credential_Access {
    meta:
        description = "Detects credential theft attempts"
        severity = "critical"
    strings:
        $cred1 = "mimikatz" ascii wide nocase
        $cred2 = "sekurlsa" ascii wide nocase
        $cred3 = "lsadump" ascii wide nocase
        $cred4 = "kerberos" ascii wide nocase
        $cred5 = "wdigest" ascii wide nocase
        $cred6 = "CredentialManager" ascii wide nocase
        $cred7 = "vaultcmd" ascii wide nocase
        $sam1 = "\\SAM" ascii wide
        $sam2 = "\\SECURITY" ascii wide
        $sam3 = "\\SYSTEM" ascii wide
    condition:
        any of ($cred*) or 2 of ($sam*)
}

rule Suspicious_Network_Activity {
    meta:
        description = "Detects suspicious network-related code"
        severity = "medium"
    strings:
        $net1 = "socket" ascii wide
        $net2 = "connect" ascii wide
        $net3 = "WSAStartup" ascii wide
        $net4 = "gethostbyname" ascii wide
        $net5 = "inet_addr" ascii wide
        $port1 = ":4444" ascii wide  // Common Metasploit port
        $port2 = ":1337" ascii wide  // Common backdoor port
        $port3 = ":31337" ascii wide // Leet port
    condition:
        3 of ($net*) and 1 of ($port*)
}

rule Obfuscated_Script {
    meta:
        description = "Detects heavily obfuscated scripts"
        severity = "medium"
    strings:
        $obs1 = /\x00[A-Za-z]\x00[A-Za-z]\x00[A-Za-z]/ // Wide string obfuscation
        $obs2 = "fromCharCode" ascii wide
        $obs3 = "String.fromCharCode" ascii wide
        $obs4 = "eval(unescape" ascii wide
        $obs5 = "document.write(unescape" ascii wide
        $b64 = /[A-Za-z0-9+\/]{100,}={0,2}/ ascii  // Long Base64 strings
    condition:
        2 of them
}

rule Suspicious_File_Operations {
    meta:
        description = "Detects suspicious file operations"
        severity = "medium"
    strings:
        $file1 = "DeleteFile" ascii wide
        $file2 = "MoveFile" ascii wide
        $file3 = "CopyFile" ascii wide
        $sys1 = "\\Windows\\System32\\" ascii wide nocase
        $sys2 = "\\Windows\\SysWOW64\\" ascii wide nocase
        $hide1 = "SetFileAttributes" ascii wide
        $hide2 = "FILE_ATTRIBUTE_HIDDEN" ascii wide
    condition:
        1 of ($file*) and 1 of ($sys*) and 1 of ($hide*)
}

rule Potential_Backdoor_Listener {
    meta:
        description = "Detects potential backdoor listener setup"
        severity = "high"
    strings:
        $listen1 = "bind" ascii wide
        $listen2 = "listen" ascii wide
        $listen3 = "accept" ascii wide
        $shell1 = "cmd.exe" ascii wide nocase
        $shell2 = "powershell" ascii wide nocase
        $shell3 = "/bin/sh" ascii wide
        $shell4 = "/bin/bash" ascii wide
    condition:
        all of ($listen*) and any of ($shell*)
}
