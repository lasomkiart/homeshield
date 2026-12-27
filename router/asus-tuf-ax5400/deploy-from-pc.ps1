param(
    [string]$RouterIp = "192.168.2.1",
    [string]$User = "Latuf",
    [int]$Port = 22
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$HostsFile = Join-Path $Root "dist\hosts.txt"
$HostsGz = Join-Path $Root "dist\hosts.txt.gz"
$InstallSh = Join-Path $PSScriptRoot "install-tuf-ax5400.sh"
$UninstallSh = Join-Path $PSScriptRoot "uninstall-tuf-ax5400.sh"

if (-not (Test-Path $HostsFile)) {
    Write-Error "dist\hosts.txt not found. Run homeshield-aggregator.exe first."
}

Write-Host "[HomeShield] Compressing hosts.txt -> hosts.txt.gz..." -ForegroundColor Cyan
python -c "import gzip, shutil; f_in=open(r'$HostsFile','rb'); f_out=gzip.open(r'$HostsGz','wb',compresslevel=9); shutil.copyfileobj(f_in,f_out); f_in.close(); f_out.close()"

Write-Host "[HomeShield] Creating /jffs/homeshield on ${RouterIp}..." -ForegroundColor Cyan
ssh -p $Port "${User}@${RouterIp}" "mkdir -p /jffs/homeshield"

Write-Host "[HomeShield] Uploading hosts.txt.gz and installer scripts..." -ForegroundColor Cyan
scp -O -P $Port "$HostsGz" "$InstallSh" "$UninstallSh" "${User}@${RouterIp}:/jffs/homeshield/"

Write-Host "[HomeShield] Running installer on TUF-AX5400..." -ForegroundColor Cyan
ssh -p $Port "${User}@${RouterIp}" "sed -i 's/\r$//' /jffs/homeshield/*.sh && chmod +x /jffs/homeshield/*.sh && sh /jffs/homeshield/install-tuf-ax5400.sh"

Write-Host "[HomeShield] Done! All devices on TUF-AX5400 are now protected." -ForegroundColor Green
