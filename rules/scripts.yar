// Script heuristics written for Sentinel (stretch goal: script files).
// Medium severity: a match makes the file SUSPICIOUS and sends it to the AI analyst,
// which reads an excerpt of the script. It never makes a script MALICIOUS on its own.

rule Script_PowerShell_Download_Exec
{
    meta:
        description = "PowerShell that downloads and runs code"
        severity = "medium"
    strings:
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Invoke-WebRequest" nocase
        $dl4 = "Net.WebClient" nocase
        $ex1 = "Invoke-Expression" nocase
        $ex2 = "IEX" fullword
        $ex3 = "Start-Process" nocase
    condition:
        filesize < 2MB and any of ($dl*) and any of ($ex*)
}

rule Script_PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell launched with a base64-encoded command"
        severity = "medium"
    strings:
        $ps = "powershell" nocase
        $enc1 = /\s-e(nc(odedcommand)?)?\s+[A-Za-z0-9+\/=]{40,}/ nocase
        $hidden = /-w(indowstyle)?\s+hidden/ nocase
    condition:
        filesize < 2MB and $ps and ($enc1 or $hidden)
}

rule Script_WSH_Dropper
{
    meta:
        description = "Windows Script Host code that fetches and runs a file"
        severity = "medium"
    strings:
        $a1 = "WScript.Shell" nocase
        $a2 = "Shell.Application" nocase
        $b1 = "MSXML2.XMLHTTP" nocase
        $b2 = "ADODB.Stream" nocase
        $b3 = "WinHttp.WinHttpRequest" nocase
        $c1 = ".Run" nocase
        $c2 = "ShellExecute" nocase
    condition:
        filesize < 2MB and any of ($a*) and any of ($b*) and any of ($c*)
}

rule Script_Batch_Defender_Tamper
{
    meta:
        description = "Batch or PowerShell that disables Windows Defender"
        severity = "medium"
    strings:
        $s1 = "Set-MpPreference -DisableRealtimeMonitoring" nocase
        $s2 = "DisableAntiSpyware" nocase
        $s3 = "Add-MpPreference -ExclusionPath" nocase
    condition:
        filesize < 2MB and any of them
}
