<#
.SYNOPSIS
  Capture a REAL pcap on Windows, build the Zeek conn.log, and print the
  train/serve feature-parity number (FlowBuilder vs Zeek on the same packets).

.DESCRIPTION
  Windows-native equivalent of capture_and_parity.sh. Captures your own
  interface with Wireshark's dumpcap while nmap scans a device you OWN
  (e.g. your phone), then runs Zeek (via Docker Desktop) and the Python
  parity harness (native).

  The parity test only needs REAL FLOWS, not successful attacks: a scan of
  your phone produces plenty of bidirectional flows even if the phone is
  locked down. You only capture PC<->phone traffic (your own interface),
  which is exactly what the scan generates.

  AUTHORISED TARGETS ONLY. Use a device and network you own.

  IMPORTANT — run PowerShell **as Administrator**: both packet capture
  (dumpcap/Npcap) and nmap's SYN scan (-sS) need raw-socket privileges.

  TIP: if -Iface "Wi-Fi" isn't found, pass the numeric index instead. List
  interfaces with:  & 'C:\Program Files\Wireshark\dumpcap.exe' -D
  and use the number shown (e.g. -Iface 4).

  De-risk first: before a live capture, run `make parity-real` (or
  scripts\make_sample_capture.py) to confirm your Python+scapy environment
  handles real pcaps. If that passes, this script feeds the same code path.

.EXAMPLE
  # find your interface name first:
  & 'C:\Program Files\Wireshark\dumpcap.exe' -D
  # then (run from the repo root, in PowerShell):
  .\attack_lab\capture_and_parity.ps1 -Iface "Wi-Fi" -Target 192.168.1.42

.EXAMPLE
  .\attack_lab\capture_and_parity.ps1 -Iface "Wi-Fi" -Target 192.168.1.42 `
      -Detector kan -Model data\kan_params.npz -Duration 45
#>
param(
  [Parameter(Mandatory=$true)][string]$Iface,            # capture interface (name or dumpcap -D index)
  [Parameter(Mandatory=$true)][string]$Target,           # IP you OWN (e.g. your phone)
  [int]$Duration = 40,                                    # capture seconds
  [string]$Detector = "lightgbm",
  [string]$Model = "data\binary_lightgbm.joblib",
  [string]$DumpcapPath = "C:\Program Files\Wireshark\dumpcap.exe",
  [string]$Out = "attack_lab\capture"
)

$ErrorActionPreference = "Stop"
$Pcap    = "$Out.pcap"
$ConnLog = "attack_lab\conn.log"

Write-Host "[capture] iface=$Iface target=$Target duration=${Duration}s -> $Pcap"
Write-Host "[capture] AUTHORISED TARGETS ONLY (your own device / network)."

if (-not (Test-Path $DumpcapPath)) {
  throw "dumpcap not found at $DumpcapPath. Install Wireshark, or pass -DumpcapPath."
}

# 1) start capture in the background, auto-stopping after $Duration seconds
$dump = Start-Process -FilePath $DumpcapPath `
  -ArgumentList @("-i", $Iface, "-w", $Pcap, "-a", "duration:$Duration") `
  -PassThru -NoNewWindow
Start-Sleep -Seconds 2

# 2) generate traffic toward the target you own
if (Get-Command nmap -ErrorAction SilentlyContinue) {
  Write-Host "[capture] nmap scan of $Target ..."
  nmap -sS -sV -T4 $Target
} else {
  Write-Warning "nmap not found (install from https://nmap.org/download.html). Pinging instead."
  for ($i=0; $i -lt 20; $i++) { ping -n 1 $Target | Out-Null }
}
# a little benign traffic toward the target too (ignored if no service)
for ($i=0; $i -lt 10; $i++) {
  try { Invoke-WebRequest -Uri "http://$Target/" -TimeoutSec 2 -UseBasicParsing | Out-Null } catch {}
}

# 3) wait for the capture window to finish
Write-Host "[capture] waiting for capture to auto-stop ..."
$dump.WaitForExit()
$sz = (Get-Item $Pcap).Length
Write-Host "[capture] saved $Pcap ($([math]::Round($sz/1KB)) KB)"

# 4) Zeek -> conn.log via Docker Desktop (native zeek on Windows is rare)
Write-Host "[zeek] building conn.log via Docker ..."
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  throw "docker not found. Install Docker Desktop, or run Zeek another way: it must produce attack_lab\conn.log"
}
$here = (Resolve-Path "attack_lab").Path
docker run --rm -v "${here}:/pcap" -w /pcap zeek/zeek:latest zeek -r "capture.pcap"
if (-not (Test-Path $ConnLog)) { throw "[zeek] conn.log not produced" }
Write-Host "[zeek] wrote $ConnLog"

# 5) the parity number (Python runs natively on Windows)
Write-Host "[parity] FlowBuilder vs Zeek on the same packets ..."
$env:PYTHONPATH = "."
python scripts\run_parity.py --pcap $Pcap --conn-log $ConnLog `
  --detector $Detector --model $Model
