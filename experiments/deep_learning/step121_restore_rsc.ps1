$ErrorActionPreference = "Stop"
Enable-NetAdapterRsc -Name "Wi-Fi" -IPv4 -NoRestart -ErrorAction Stop
Get-NetAdapterRsc -Name "Wi-Fi" | Format-List Name,IPv4Enabled,IPv4OperationalState
