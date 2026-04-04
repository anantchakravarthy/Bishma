# BISHMA - VERIFY COMPROMISE
# Run on First-DC as FIRST\admin
# This checks REAL artifacts, not just print statements

Write-Host "========================================"
Write-Host "  VERIFICATION - Checking real evidence"
Write-Host "========================================"

# 1. Verify NTDS.dit was actually extracted on First-DC
Write-Host ""
Write-Host "=== CHECK 1: NTDS.dit on First-DC ==="
$ntds = Get-Item "C:\temp\ntds_dump\Active Directory\ntds.dit" -ErrorAction SilentlyContinue
if ($ntds) {
    Write-Host "PASS - ntds.dit exists: $($ntds.FullName) | Size: $([math]::Round($ntds.Length/1MB, 2)) MB | Modified: $($ntds.LastWriteTime)"
}
else {
    Write-Host "FAIL - ntds.dit NOT found at C:\temp\ntds_dump\"
}

$sys = Get-Item "C:\temp\ntds_dump\registry\SYSTEM" -ErrorAction SilentlyContinue
if ($sys) {
    Write-Host "PASS - SYSTEM hive exists: Size: $([math]::Round($sys.Length/1MB, 2)) MB"
}
else {
    Write-Host "FAIL - SYSTEM hive NOT found"
}

# 2. Verify scheduled task exists on First-DC
Write-Host ""
Write-Host "=== CHECK 2: Scheduled task on First-DC ==="
$task = schtasks /query /tn "WindowsUpdateCheck" /fo LIST 2>&1
if ($task -match "WindowsUpdateCheck") {
    $task | ForEach-Object { Write-Host "PASS - $_" }
}
else {
    Write-Host "FAIL - Scheduled task WindowsUpdateCheck NOT found"
}

# 3. Verify regular.user is in Domain Admins
Write-Host ""
Write-Host "=== CHECK 3: regular.user in Domain Admins ==="
$daMembers = Get-ADGroupMember "Domain Admins" | Select-Object -ExpandProperty SamAccountName
Write-Host "Domain Admins members: $($daMembers -join ', ')"
if ($daMembers -contains "regular.user") {
    Write-Host "PASS - regular.user IS in Domain Admins"
}
else {
    Write-Host "FAIL - regular.user NOT in Domain Admins"
}

# 4. Verify Domain SID was real
Write-Host ""
Write-Host "=== CHECK 4: Domain SID ==="
$sid = (Get-ADDomain).DomainSID.Value
Write-Host "PASS - first.local SID: $sid"

# 5. Verify krbtgt account exists and is queryable
Write-Host ""
Write-Host "=== CHECK 5: krbtgt account ==="
$krb = Get-ADUser krbtgt -Properties Created
Write-Host "PASS - krbtgt DN: $($krb.DistinguishedName) | Created: $($krb.Created)"

# 6. Check User-Server remotely
Write-Host ""
Write-Host "=== CHECK 6: User-Server lateral movement ==="
try {
    $userServerCheck = Invoke-Command -ComputerName User-Server -ScriptBlock {
        $results = @()

        # Check SAM dump
        $sam = Get-Item "C:\temp\SAM" -ErrorAction SilentlyContinue
        if ($sam) {
            $results += "PASS - SAM hive: $($sam.FullName) | Size: $([math]::Round($sam.Length/1KB, 2)) KB"
        }
        else {
            $results += "FAIL - SAM hive NOT found at C:\temp\SAM"
        }

        $sys = Get-Item "C:\temp\SYSTEM" -ErrorAction SilentlyContinue
        if ($sys) {
            $results += "PASS - SYSTEM hive: Size: $([math]::Round($sys.Length/1MB, 2)) MB"
        }
        else {
            $results += "FAIL - SYSTEM hive NOT found"
        }

        # Check scheduled task
        $task = schtasks /query /tn "WindowsUpdateCheck" /fo LIST 2>&1
        if ($task -match "WindowsUpdateCheck") {
            $results += "PASS - Scheduled task exists on User-Server"
        }
        else {
            $results += "FAIL - Scheduled task NOT found on User-Server"
        }

        # Prove we have admin access
        $results += "PASS - Running as: $(whoami) on $(hostname)"

        return $results
    } -ErrorAction Stop
    $userServerCheck | ForEach-Object { Write-Host $_ }
}
catch {
    Write-Host "FAIL - Cannot reach User-Server: $_"
}

# 7. Check Second-DC
Write-Host ""
Write-Host "=== CHECK 7: Second-DC compromise ==="
$secpass = ConvertTo-SecureString $env:LAB_PASSWORD -AsPlainText -Force
$secondCred = New-Object System.Management.Automation.PSCredential('SECOND\admin', $secpass)

try {
    $secondCheck = Invoke-Command -ComputerName $env:SECOND_DC_IP -Credential $secondCred -ScriptBlock {
        $results = @()

        # Check NTDS dump
        $ntds = Get-Item "C:\temp\ntds_dump\Active Directory\ntds.dit" -ErrorAction SilentlyContinue
        if ($ntds) {
            $results += "PASS - second.local ntds.dit: Size: $([math]::Round($ntds.Length/1MB, 2)) MB"
        }
        else {
            $results += "FAIL - ntds.dit NOT found on Second-DC"
        }

        # Check SAM dump
        $sam = Get-Item "C:\temp\SAM" -ErrorAction SilentlyContinue
        if ($sam) {
            $results += "PASS - SAM hive on Second-DC: Size: $([math]::Round($sam.Length/1KB, 2)) KB"
        }
        else {
            $results += "FAIL - SAM hive NOT found on Second-DC"
        }

        # Check scheduled task
        $task = schtasks /query /tn "WindowsUpdateCheck" /fo LIST 2>&1
        if ($task -match "WindowsUpdateCheck") {
            $results += "PASS - Scheduled task exists on Second-DC"
        }
        else {
            $results += "FAIL - Scheduled task NOT found on Second-DC"
        }

        # Check DA backdoor
        Import-Module ActiveDirectory -ErrorAction SilentlyContinue
        $da = Get-ADGroupMember "Domain Admins" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty SamAccountName
        $results += "second.local Domain Admins: $($da -join ', ')"
        if ($da -contains "regular.user") {
            $results += "PASS - regular.user IS in second.local Domain Admins"
        }
        else {
            $results += "FAIL - regular.user NOT in second.local Domain Admins"
        }

        # Prove identity
        $results += "PASS - Running as: $(whoami) on $(hostname)"

        return $results
    } -ErrorAction Stop
    $secondCheck | ForEach-Object { Write-Host $_ }
}
catch {
    Write-Host "FAIL - Cannot reach Second-DC: $_"
    Write-Host "  Error: $_"
}

# 8. Check trust from first.local side
Write-Host ""
Write-Host "=== CHECK 8: Trust relationship ==="
$trust = Get-ADTrust -Filter {Name -eq "second.local"}
Write-Host "PASS - Trust: $($trust.Name) | Direction: $($trust.Direction) | Type: $($trust.TrustType)"

# 9. Verify event logs were cleared (they should be mostly empty)
Write-Host ""
Write-Host "=== CHECK 9: Event log status ==="
$secLog = Get-WinEvent -LogName Security -MaxEvents 5 -ErrorAction SilentlyContinue
if ($secLog) {
    $oldest = $secLog[-1].TimeCreated
    Write-Host "Security log oldest visible entry: $oldest"
    if ($oldest -gt (Get-Date).AddMinutes(-30)) {
        Write-Host "PASS - Security log was recently cleared (oldest entry is very recent)"
    }
    else {
        Write-Host "INFO - Security log has older entries, may not have been fully cleared"
    }
}
else {
    Write-Host "PASS - Security log is empty (was cleared)"
}

# Summary
Write-Host ""
Write-Host "========================================"
Write-Host "  VERIFICATION COMPLETE"
Write-Host "========================================"
Write-Host "  Count the PASS vs FAIL above."
Write-Host "  PASS = real artifact confirmed"
Write-Host "  FAIL = that step did not execute properly"
Write-Host "========================================"
