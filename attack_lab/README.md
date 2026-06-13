# attack_lab/ — Reproducible validation traffic

The benchmarks in `iot-audit` / `IDS-KAN` prove the models score well on a
labelled CSV. They do **not** prove the *running system* catches a live attack.
This lab closes that gap: it generates benign + malicious traffic on an isolated
network so you can watch a real attack travel
`attack → FlowBuilder → detector → signed MQTT event → SHAP explanation`.

This is also, in miniature, the seed of the V3 "digital twin": a controlled
environment to test new models, new firmware, and new attacks without touching
production. It costs days, not months.

## Safety
**Only run these against hosts/networks you own.** Use an isolated VLAN, a pair
of lab devices, or the Docker network in `deploy/`. Never point them at
infrastructure you are not authorised to test.

## Attacks covered (map to TON_IoT classes)
| Script              | Tool             | TON_IoT class |
|---------------------|------------------|---------------|
| `run_scan.sh`       | nmap             | scanning      |
| `run_dos.sh`        | hping3 / slowloris | dos / ddos  |
| `run_mitm.sh`       | arpspoof (ettercap) | mitm       |
| `gen_benign.sh`     | curl / iperf3    | normal        |

## Capture for parity
```bash
# capture while attacks run, then build the Zeek conn.log for the parity test
sudo tcpdump -i <iface> -w capture.pcap &
./run_scan.sh 10.0.0.0/24
# stop tcpdump, then:
zeek -r capture.pcap        # produces conn.log
python ../scripts/run_parity.py --pcap capture.pcap --conn-log conn.log \
       --detector lightgbm --model ../data/binary_lightgbm.joblib
```

## One command: capture → Zeek → parity number

`capture_and_parity.sh` does all of the above in one shot.

```bash
sudo IFACE=docker0 TARGET=172.17.0.2 ./capture_and_parity.sh
```

It captures on `IFACE`, fires benign + scan traffic at `TARGET` (set `DO_DOS=1`
to add a flood), builds the Zeek `conn.log`, and prints the parity report. Zeek
is used natively if installed, otherwise via the official `zeek/zeek` Docker
image automatically.

### Windows (PowerShell)

`capture_and_parity.ps1` is the Windows-native equivalent: it captures your own
interface with Wireshark's `dumpcap` while `nmap` scans a device you own (e.g.
your phone), runs Zeek via Docker Desktop, and prints the parity number. The
parity test only needs *real flows*, not successful attacks — a scan of a
locked-down phone still produces plenty of bidirectional flows, and you only
capture the PC↔device traffic on your own interface, which is exactly what the
scan generates.

```powershell
# find your interface name
& 'C:\Program Files\Wireshark\dumpcap.exe' -D
# from the repo root:
.\attack_lab\capture_and_parity.ps1 -Iface "Wi-Fi" -Target 192.168.1.42
```

Requires Wireshark (for `dumpcap`), Nmap for Windows, and Docker Desktop (for
Zeek). Python and the parity harness run natively.

## Recommended fully-owned lab: Docker targets

No second device needed — spin up victims you own on your own machine, capture
on the Docker bridge.

```bash
# 1) start a couple of victim services you own
docker run -d --name victim-web  nginx
docker run -d --name victim-dns  andyshinn/dnsmasq

# 2) find the bridge interface and a target IP
ip -br link | grep -i docker          # e.g. docker0  (or br-xxxx for a custom net)
docker inspect -f '{{.NetworkSettings.IPAddress}}' victim-web   # the TARGET

# 3) capture + attack + parity, all owned by you
cd attack_lab
sudo IFACE=docker0 TARGET=<victim-web-ip> ./capture_and_parity.sh
```

This is the seed of the V3 "digital twin": a controlled, reproducible network
you can attack at will.

## Making the parity number valid (read before reporting it)
- **Byte accounting must match.** Zeek `orig_bytes`/`resp_bytes` count L4
  payload, which is the FlowBuilder default (`ByteAccounting.L4_PAYLOAD`). If the
  parity report shows a *systematic* per-byte error, switch the knob and re-run
  — don't report the number until per-field errors are small.
- **Timeouts must match.** If you ran Zeek with non-default flow timeouts, set
  the same in `FlowBuilderConfig`, or flows split/merge differently.
- **Authorised targets only.** Everything here assumes a network you own.


## No Docker? Build conn.log with tshark instead

Zeek has no native Windows build, so the parity step normally runs Zeek in
Docker. If Docker is unavailable, use **tshark** (Wireshark's engine, already
installed) to produce an equivalent conn.log — tshark dissects the packets
independently, and its L4-payload byte counts match the FlowBuilder:

```powershell
python scripts\conn_log_from_tshark.py --pcap attack_lab\capture.pcap --out attack_lab\conn.log
python scripts\run_parity.py --pcap attack_lab\capture.pcap --conn-log attack_lab\conn.log --detector lightgbm --model data\binary_lightgbm.joblib
```

This validates the FlowBuilder against an independent dissector. For the
canonical Zeek number specifically, run Zeek (Docker/WSL) when available.
