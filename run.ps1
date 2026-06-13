<#
.SYNOPSIS
  Windows task runner — the equivalent of `make` for this project.
  Windows has no `make`, so this dispatches the same commands.

.EXAMPLE
  .\run.ps1 install        # install Python dependencies
  .\run.ps1 parity-real    # verify the real-capture pipeline (needs scapy)
  .\run.ps1 train          # train LightGBM on data\train_test_network.csv
  .\run.ps1 export-kan     # export the KAN
  .\run.ps1 demo           # run the end-to-end pipeline demo
  .\run.ps1 test           # run the unit suite
#>
param([Parameter(Mandatory=$true)][string]$Target)

$ErrorActionPreference = "Stop"
$env:PYTHONPATH = "."

# pick python or py launcher (PowerShell 5.1 compatible)
$PY = $null
if (Get-Command python -ErrorAction SilentlyContinue) { $PY = "python" }
elseif (Get-Command py -ErrorAction SilentlyContinue) { $PY = "py" }
if (-not $PY) { throw "Python not found. Install Python 3.10+ from https://www.python.org/downloads/ and tick 'Add to PATH'." }

switch ($Target) {
  "install" {
    & $PY -m pip install numpy pandas scipy scikit-learn joblib lightgbm scapy
  }
  "install-full" {
    & $PY -m pip install -r requirements-dev.txt
  }
  "test" {
    & $PY -m pytest tests/ -q
  }
  "parity" {
    & $PY scripts\run_parity.py --self-test
  }
  "parity-real" {
    & $PY scripts\make_sample_capture.py
    & $PY scripts\run_parity.py --pcap attack_lab\sample.pcap --conn-log attack_lab\sample_conn.log --detector lightgbm --model data\binary_lightgbm.joblib
  }
  "demo" {
    & $PY scripts\demo_offline.py --detector lightgbm --model data\binary_lightgbm.joblib
  }
  "train" {
    & $PY scripts\train_example.py
  }
  "train-multiclass" {
    & $PY scripts\train_multiclass.py
  }
  "export-kan" {
    & $PY scripts\export_kan.py
  }
  "export-kan-multiclass" {
    & $PY scripts\export_kan_multiclass.py
  }
  "gen-feature-order" {
    & $PY scripts\gen_feature_order.py
  }
  default {
    Write-Host "Unknown target: $Target" -ForegroundColor Yellow
    Write-Host "Available: install  install-full  test  parity  parity-real  demo  train  train-multiclass  export-kan  export-kan-multiclass  gen-feature-order"
  }
}
