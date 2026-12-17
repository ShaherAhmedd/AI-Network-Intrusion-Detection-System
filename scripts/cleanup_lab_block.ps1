$ErrorActionPreference = "Stop"

$ruleName = "NIDPS-LAB-BLOCK-19216856101"
$logPath = "C:\ProgramData\NIDPSLab\cleanup.log"

try {
    $rule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue

    if ($rule) {
        Remove-NetFirewallRule -Name $ruleName -ErrorAction Stop
    }

    $remaining = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue

    if ($remaining) {
        throw "Firewall rule still exists."
    }

    Add-Content -Path $logPath -Value "$(Get-Date -Format o) | SUCCESS | Rule absent"
    exit 0
}
catch {
    Add-Content -Path $logPath -Value "$(Get-Date -Format o) | FAILED | $($_.Exception.Message)"
    exit 1
}
