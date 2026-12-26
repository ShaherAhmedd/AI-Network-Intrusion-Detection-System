$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $root ".venv\Scripts\python.exe"
$app = Join-Path $root "dashboard\app.py"
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$runtime = Join-Path $root ".nidps_dashboard_runtime"

New-Item -ItemType Directory -Path $runtime -Force | Out-Null

function Notify($message) {
    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.MessageBox]::Show(
        $message, "NIDPS Launcher"
    ) | Out-Null
}

try {
    if (-not (Test-Path $python)) {
        throw "Python virtual environment not found."
    }

    if (-not (Test-Path $app)) {
        throw "Dashboard application not found."
    }

    # Start laboratory VMs if they are not already running.
    $vmErrors = @()

    if (Test-Path $vbox) {
        $running = (& $vbox list runningvms 2>&1) -join "`n"

        foreach ($vm in @("IDS-Ubuntu-Target", "IDS-Ubuntu-Tester")) {
            if ($running -notmatch [regex]::Escape('"' + $vm + '"')) {
                $output = & $vbox startvm $vm --type headless 2>&1

                if ($LASTEXITCODE -ne 0) {
                    $vmErrors += "${vm}: $output"
                }
            }
        }
    }
    else {
        $vmErrors += "VirtualBox not found."
    }

    # Reuse existing project dashboard when possible.
    $existing = Get-CimInstance Win32_Process |
        Where-Object {
            $_.Name -match "^python(w)?\.exe$" -and
            $_.CommandLine -match "streamlit" -and
            $_.CommandLine -match "dashboard.app.py"
        }

    if (-not $existing) {
        $stdout = Join-Path $runtime "streamlit_stdout.log"
        $stderr = Join-Path $runtime "streamlit_stderr.log"

        Start-Process `
            -FilePath $python `
            -WorkingDirectory $root `
            -ArgumentList @(
                "-m", "streamlit", "run",
                "dashboard/app.py",
                "--server.address", "127.0.0.1",
                "--server.port", "8501",
                "--server.headless", "true"
            ) `
            -WindowStyle Hidden `
            -RedirectStandardOutput $stdout `
            -RedirectStandardError $stderr
    }

    Start-Sleep -Seconds 3

    $ready = Get-NetTCPConnection `
        -LocalPort 8501 `
        -State Listen `
        -ErrorAction SilentlyContinue

    if (-not $ready) {
        throw "Dashboard did not start. Check Streamlit logs."
    }

    Start-Process "http://127.0.0.1:8501"

    if ($vmErrors.Count -gt 0) {
        Notify (
            "Dashboard launched. Some lab VMs need attention:`n" +
            ($vmErrors -join "`n")
        )
    }
}
catch {
    Notify ("NIDPS startup failed:`n" + $_.Exception.Message)
}
