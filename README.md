# DynoHash

DynoHash is a CSE 5472 prototype for adaptive load balancing and distributed stateful DDoS detection. Hashing gives packets of the same flow a stable path, but a few busy buckets can leave one detector doing most of the work. DynoHash uses observed load to move a whole bucket and transfers its recent detection state to the new owner.

## How it works

| Component | Responsibility |
| --- | --- |
| Mininet and BMv2 | One sender, one software switch, and three detectors. The P4 pipeline hashes the directional IPv4 source and destination addresses, TCP/UDP source and destination ports, and protocol with CRC32 into 64 buckets. It counts packets and bytes by bucket, selects an egress port and rewrites the Ethernet destination. |
| Detectors and collector | Detectors capture on their data interfaces and publish bounded rolling workload statistics and local volume alerts. The collector validates and serves the latest readings over the isolated management network. |
| Adaptive controller | Compares fresh detector packet rates with switch counter deltas. It waits for sustained imbalance, estimates which active bucket would reduce the load gap, and applies cooldowns and an action budget. Live migration verifies all 64 assignments after one guarded MODIFY. |
| State transfer | Stages a bounded bucket snapshot at the destination before the switch change and commits after ownership readback. The source retains its history. The destination merges arrivals captured after preparation. |
| Global aggregator and monitoring | Detectors report fresh captures by victim in aligned time windows. The aggregator combines reports and flags threshold crossings, with completeness tracked independently. Prometheus scrapes detector, controller, and aggregator metrics. Grafana displays the lab measurements. |

| Path | Contents |
| --- | --- |
| `p4/`, `config/` | P4 source, shipped hash artifacts, and service settings |
| `controller/`, `detectors/`, `aggregation/` | Runtime services, decision logic, and state transfer |
| `evaluation/`, `traffic/` | Benign fixtures, observer, verification, analysis, and offline capture tools |
| `tests/`, `tools/` | Test suites, Mininet topology and harnesses, initializer, native hash oracle, and pinned dependencies |
| `monitoring/`, `docs/` | Monitoring definitions, [technical reference](docs/technical-reference.md), and historical evidence summaries |

## Set up the lab VM

The reference environment is Ubuntu 22.04 x86-64, Python 3.10, Mininet 2.3.0, p4c 1.2.4.2 (package `1.2.4.2-3`), and BMv2 package `1.15.0-9`. Version records are under [tools/](tools/). The cleanup checks use the existing VM. The fresh-system package installation below was reviewed and was not rerun.

Use a dedicated Linux VM with sudo for Mininet, virtual Ethernet links, and raw packet capture. Install system Python's Mininet and Prometheus modules for the topology helpers. The services and analysis use their own virtual environment.

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg make g++ iproute2 tcpdump \
  python3-venv mininet python3-prometheus-client libgmp-dev libjsoncpp-dev \
  libxxhash-dev prometheus
sudo install -d -m 0755 /etc/apt/keyrings
p4_repo='https://download.opensuse.org/repositories/home:/p4lang/xUbuntu_22.04'
curl -fsSL "$p4_repo/Release.key" | sudo tee /etc/apt/keyrings/p4lang.asc >/dev/null
printf 'deb [signed-by=/etc/apt/keyrings/p4lang.asc] %s/ /\n' "$p4_repo" |
  sudo tee /etc/apt/sources.list.d/home_p4lang.list >/dev/null
curl -fsSL https://apt.grafana.com/gpg-full.key |
  sudo tee /etc/apt/keyrings/grafana.asc >/dev/null
printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main' |
  sudo tee /etc/apt/sources.list.d/grafana.list >/dev/null
sudo chmod a+r /etc/apt/keyrings/{p4lang,grafana}.asc
sudo apt-get update
apt-cache policy p4lang-p4c p4lang-bmv2
sudo apt-get install -y p4lang-p4c p4lang-bmv2 grafana
```

Package repositories may offer versions newer than the recorded toolchain. Use the recorded versions when available and run the checks below with the versions actually installed. The native oracle needs the BMv2 headers and library supplied by the reference `p4lang-bmv2` package, including `/usr/include/bm/bm_sim/phv.h`, `/usr/bin/simple_switch_grpc`, and `/usr/lib/x86_64-linux-gnu/libbmall.so.0.0.0`. Resolve missing native dependencies before continuing. [Grafana package installation](https://grafana.com/docs/grafana/latest/setup-grafana/installation/debian/)

From the extracted repository root:

```bash
export DYNOHASH_REPO="$PWD"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r tools/evaluation-requirements.txt
python -m pip check
/usr/bin/python3 -c 'import mininet, prometheus_client.parser'
p4c-bm2-ss --version
dpkg-query -W p4lang-p4c p4lang-bmv2
```

## Terminal 2 · Build, generate evidence, and reserve runs

Build the hash variant into a temporary directory to check its layout and P4Info. Live hash runs use the shipped JSON and P4Info. The rebuilt JSON may differ in source locations and compiler-generated names. Build the round-robin variant separately with its existing Make target.

```bash
check_build=$(mktemp -d)
p4c-bm2-ss --p4v 16 --p4runtime-files "$check_build/dynohash.p4info.txt" \
  -o "$check_build/dynohash.json" p4/dynohash.p4
python -c 'import sys; from detectors.bucket_hash import check_layout; check_layout(sys.argv[1])' \
  "$check_build/dynohash.json"
cmp "$check_build/dynohash.p4info.txt" p4/dynohash.p4info.txt
make checkpoint7-round-robin
```

Create a fresh results directory outside the repository. Hash evidence proves that Python and the installed BMv2 serialize the same 13-byte tuple and compute the same CRC. State transfer uses this proof to attribute captures to the right bucket, then separately checks the live switch device JSON. The oracle checks 10,107 vectors covering all 64 buckets and records fingerprints and absolute paths. Generate fresh evidence after moving the checkout or changing the hash pipeline source or JSON, attribution module, oracle source, or fingerprinted BMv2 binary or library. Create new reservations after regenerating the proof.

```bash
mkdir -p "$HOME/dynohash-results"
export CP7_ROOT="$(mktemp -d "$HOME/dynohash-results/dynohash-XXXXXX")"
export DYNOHASH_HASH_EVIDENCE="$CP7_ROOT/hash-evidence.json"
printf 'Results directory: %s\n' "$CP7_ROOT"
python tools/verify_checkpoint5_hash.py --output "$DYNOHASH_HASH_EVIDENCE"
python -c 'import os; from detectors.bucket_hash import verify_evidence; print(verify_evidence(os.environ["DYNOHASH_HASH_EVIDENCE"]))'
```

Create a state-enabled configuration for both the adaptive controller and the detectors. Keep the default disabled configuration for the fixed baselines. Every reservation receives the evidence path for fixture attribution. The automated state suite uses the exported `DYNOHASH_HASH_EVIDENCE` variable.

```bash
.venv/bin/python - <<'PY'
import json, os
from pathlib import Path
root = Path(os.environ['CP7_ROOT']).resolve()
config = json.loads(Path('config/checkpoint5.json').read_text())
config.update(enabled=True, attribution_evidence=os.environ['DYNOHASH_HASH_EVIDENCE'],
              journal_directory=str(root / 'state-journal'))
with (root / 'state-enabled.json').open('x') as out:
    json.dump(config, out, indent=2)
PY
for workload in balanced imbalanced; do
  for mode in static packet-round-robin dynohash; do
    state=config/checkpoint5.json
    if [ "$mode" = dynohash ]; then state="$CP7_ROOT/state-enabled.json"; fi
    .venv/bin/python -m evaluation.benign "$CP7_ROOT" "$mode" "$workload" \
      --evidence "$DYNOHASH_HASH_EVIDENCE" --state-config "$state" --repeat-count 3
  done
done
```

The reservation loop creates three repeats for each of the six mode/workload pairs. Both built-in workloads offer 720 UDP packets/s for 24 seconds on the isolated Mininet data path. Balanced uses three distinct buckets at 240 PPS each. Imbalanced uses four buckets at 240, 240, 210 and 30 PPS, with initial detector loads of 480, 210 and 30 PPS. For a short demonstration, run only `dynohash` / `imbalanced` / repeat 1 after reservation. Keep the default global threshold of 1,500 PPS for these benign workloads. Show the dashboard during the run and use the journal and verifier for migration proof.

## Configuration

| File | Settings used in the lab |
| --- | --- |
| `config/dynohash.json` | 64 buckets. Sender on port 1. Detectors d1, d2 and d3 on ports 2–4 with data IPs 10.0.0.11–13 and configured MAC addresses. Initial ownership rotates through d1, d2 and d3 by bucket. |
| `config/checkpoint3.json` | Local rolling bins, 1,000 PPS local threshold, and telemetry delivery to the collector |
| `config/checkpoint4.json` | Freshness, sustained imbalance, migration benefit, settling and cooldown. Default budget is one migration. |
| `config/checkpoint5.json` | Opt-in state transfer, snapshot bounds, evidence path, and journal directory |
| `config/checkpoint6.json` | One-second observation windows, two seconds of grace, global volume rule and metrics ports |

| Endpoint | Lab address |
| --- | --- |
| BMv2 P4Runtime and Thrift | `127.0.0.1:50051` and port `9090` |
| Management bridge, collector and aggregator | `172.18.50.1`, collector `:8080`, aggregator `:8092` |
| Detector management and metrics | `172.18.50.11–13`, state agents `:8091` when enabled, metrics `:9106` |
| Controller metrics | `172.18.50.1:9107` when the controller is running |
| Prometheus and Grafana | `127.0.0.1:9091` and `127.0.0.1:3000` |

## Start and run one repeat

Run regular-terminal commands from the repository root. In each of terminals 1–7, set the same repository and results paths and select the same mode, workload, and repeat. Replace the paths below with the actual absolute paths.

```bash
export DYNOHASH_REPO=/path/to/DynoHash
export CP7_ROOT=/path/to/the/new/results-directory
cd "$DYNOHASH_REPO"
source .venv/bin/activate
export PYTHONDONTWRITEBYTECODE=1
export DYNOHASH_HASH_EVIDENCE="$CP7_ROOT/hash-evidence.json"
export CP7_MODE=dynohash CP7_WORKLOAD=imbalanced CP7_REPEAT=1
export CP7_RUN="$CP7_ROOT/$CP7_MODE-$CP7_WORKLOAD"
export CP7_LIVE="$CP7_RUN/live-$(printf '%03d' "$CP7_REPEAT")"
export CP7_PIPELINE=hash CP7_STATE="$PWD/config/checkpoint5.json"
if [ "$CP7_MODE" = packet-round-robin ]; then export CP7_PIPELINE=packet-round-robin; fi
if [ "$CP7_MODE" = dynohash ]; then export CP7_STATE="$CP7_ROOT/state-enabled.json"; fi
```

Follow the steps in order. Select each of `static`, `packet-round-robin`, and
`dynohash` with both workloads and repeats 1–3 for the full comparison.
Each repeat uses fresh services and an empty switch.

### 1. Terminal 2 → Terminal 1 → Terminal 2 · Start and initialize the switch

Start only a fresh, authorized isolated topology. Check for an existing
management bridge, BMv2 process and bound ports. Resolve collisions with
the owner before starting. In terminal 2, check for collisions, then reserve
the per-repeat live evidence directory. If the repeat slot is already occupied
or the directory creation fails, stop before starting services.

```bash
ip link show dev dh-mgmt-br
pgrep -af '[s]imple_switch_grpc'
ss -lnt
test -f "$CP7_RUN/manifest.json" &&
  test ! -e "$CP7_RUN/repeat-$(printf '%03d' "$CP7_REPEAT")" &&
  mkdir "$CP7_LIVE"
set -o noclobber
```

At terminal 1, start the fresh topology with the matching pipeline mode.

```bash
sudo env "PYTHONPATH=$PWD" "PYTHONDONTWRITEBYTECODE=1" \
  "CP7_RUN=$CP7_RUN" "CP7_REPEAT=$CP7_REPEAT" "CP7_LIVE=$CP7_LIVE" "CP7_STATE=$CP7_STATE" \
  /usr/bin/python3 tests/topology/dynohash_detectors.py --mode "$CP7_PIPELINE"
```

In terminal 2, provision the new empty switch before starting the controller.
Get the PID with `py net.dynohash_switch.pid` in terminal 1 and type it when
prompted in terminal 2.

```bash
PYTHONPATH=. .venv/bin/python tools/initialize_checkpoint2.py \
  --new-empty-switch --mode "$CP7_PIPELINE"
read -r -p 'BMv2 PID from Mininet: ' CP7_PID
.venv/bin/python -m evaluation.verify snapshot "$CP7_MODE" "$CP7_PID" \
  "$CP7_LIVE/switch-before.json"
```

Static and DynoHash both use the CRC32 hash pipeline. Packet RR uses a
compile-time selector and a one-cell BMv2 register advanced atomically once per
accepted packet. Slots 0, 1 and 2 map to d1, d2 and d3. Hash counters in this
variant still describe the input five-tuples. Detector observations supply RR
delivery measurements. The verification checks the expected round-robin
totals from a fresh cursor. It does not measure per-packet egress order.

### 2. Terminals 3 and 4 · Collector and aggregator

Start the collector in terminal 3:

```bash
set -o noclobber
.venv/bin/python -m detectors.collector --bind 172.18.50.1 --port 8080 \
  > "$CP7_LIVE/collector.log" 2>&1
```

Start the aggregator in terminal 4:

```bash
set -o noclobber
.venv/bin/python -m aggregation.server --config config/checkpoint6.json \
  > "$CP7_LIVE/aggregator.log" 2>&1
```

### 3. Terminal 1, then Terminal 2 · Detectors and readiness

At the **Mininet CLI**, enter one line per command. Each detector reads the
selected state config and the same aggregation config as the aggregator.

```text
px import os, runpy, subprocess
px cp7 = runpy.run_path('tests/topology/checkpoint7_evaluation.py')
px cp7_live = os.environ['CP7_LIVE']
px cp7_run = os.environ['CP7_RUN']
px cp7_repeat = int(os.environ['CP7_REPEAT'])
px cp7_args = ['.venv/bin/python', '-m', 'detectors.minimal_detector', '--state-config', os.environ['CP7_STATE'], '--aggregation-config', 'config/checkpoint6.json']
px cp7_d1 = d1.popen(cp7_args + ['--server-id', 'd1', '--interface', 'd1-eth0'], stdout=open(cp7_live + '/d1.log', 'x'), stderr=subprocess.STDOUT)
px cp7_d2 = d2.popen(cp7_args + ['--server-id', 'd2', '--interface', 'd2-eth0'], stdout=open(cp7_live + '/d2.log', 'x'), stderr=subprocess.STDOUT)
px cp7_d3 = d3.popen(cp7_args + ['--server-id', 'd3', '--interface', 'd3-eth0'], stdout=open(cp7_live + '/d3.log', 'x'), stderr=subprocess.STDOUT)
py (cp7_d1.poll(), cp7_d2.poll(), cp7_d3.poll())
py cp7['exercise'](net, cp7_live + '/readiness.json')
```

Expect three running processes and `PASSED` results for topology and all
four endpoints. In terminal 2, inspect fresh collector telemetry and the
aggregator's detector status before starting the measurement.

```bash
curl --noproxy '*' -fsS http://172.18.50.1:8080/api/v1/telemetry \
  > "$CP7_LIVE/telemetry-before.json"
curl --noproxy '*' -fsS http://172.18.50.1:8092/api/v1/status \
  > "$CP7_LIVE/aggregation-before.json"
```

### 4. Terminal 5 · Adaptive controller for DynoHash only

Start the sole P4Runtime controller process after the baseline snapshot.
Skip terminal 5 for both fixed baselines. Keep the other services running for
the comparison.
The live path requires both flags and enabled state transfer. Leave the
default one-migration budget in place. For a preview from an idle topology,
omit both live flags and stop that preview before starting any measured run.

```bash
set -o noclobber
.venv/bin/python -m controller.adaptive_cli --iterations 600 \
  --config config/checkpoint4.json --aggregation-config config/checkpoint6.json \
  --state-config "$CP7_STATE" --live --acknowledge-state-loss \
  > "$CP7_LIVE/controller.jsonl"
```

### 5. Terminal 6, then Terminal 7 · Prometheus and Grafana

Start Prometheus in terminal 6 and Grafana in terminal 7. Keep the scrape
arrangement and resource allocations the same across comparison runs.

```bash
promtool check config monitoring/prometheus/prometheus.yml
prometheus --config.file=monitoring/prometheus/prometheus.yml \
  --web.listen-address=127.0.0.1:9091 \
  --storage.tsdb.path="$CP7_LIVE/prometheus" --storage.tsdb.retention.time=1d
```

```bash
export DYNOHASH_GRAFANA_DASHBOARDS="$PWD/monitoring/grafana/dashboards"
export GF_PATHS_PROVISIONING="$PWD/monitoring/grafana/provisioning"
export GF_PATHS_DATA="$(mktemp -d "$CP7_LIVE/grafana-XXXXXX")"
export GF_PATHS_LOGS="$GF_PATHS_DATA/log"
export GF_PATHS_PLUGINS="$GF_PATHS_DATA/plugins"
export GF_SERVER_HTTP_ADDR=127.0.0.1 GF_SERVER_HTTP_PORT=3000
grafana server --homepath /usr/share/grafana
```

On installations with the older executable, use
`grafana-server --homepath /usr/share/grafana`. Open the dashboard in a browser
on the VM and complete Grafana's initial sign-in on fresh instances.
From a remote workstation, forward localhost ports 3000 and 9091 over SSH
if needed. [DynoHash dashboard](http://127.0.0.1:3000/d/dynohash-overview)

Verify the targets before running the workload. Expect three detector targets
plus the aggregator, and a fifth healthy target while the DynoHash controller
is running. The controller target is down during fixed-mode repeats.
[Prometheus targets](http://127.0.0.1:9091/targets)

```bash
curl --noproxy '*' -fsS http://127.0.0.1:9091/-/ready
curl --noproxy '*' -fsS http://127.0.0.1:3000/api/health
```

### 6. Terminals 1 and 2 · Sender, observer, and verification

From the **Mininet CLI** in terminal 1, queue the sender in a background
thread. The CLI stays available while the sender waits up to 90 seconds
for an observer attempt. The sender validates the topology and reserved
built-in fixture before acknowledging the selected repeat and BMv2 PID.

```text
px from threading import Thread
px cp7_sender = Thread(target=cp7['send_benign'], args=(net, cp7_run, cp7_repeat), kwargs={'allow_live': True})
px cp7_sender.start()
```

Start the observer in terminal 2 within that startup window. The observer
allows 15 seconds for sender readiness before warm-up. It releases the
sender after the idle baseline scrape for the existing two-second offset.
The sender allows up to 30 seconds for release after readiness, and up to
two seconds of launch grace after the scheduled release. No terminal switch
is needed at the measurement boundary.

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m evaluation.observe "$CP7_RUN" --repeat "$CP7_REPEAT"
```

After observer success, capture the monitoring and aggregation evidence in
terminal 2. If the observer fails, follow the recovery instructions below.

```bash
curl --noproxy '*' -fsS http://127.0.0.1:9091/api/v1/targets > "$CP7_LIVE/prometheus-targets.json"
curl --noproxy '*' -fsS http://172.18.50.1:8092/api/v1/status > "$CP7_LIVE/aggregation-after.json"
```

After a successful observation, stop the controller with Ctrl-C in terminal 5
for DynoHash and confirm it has exited.
Review the termination and capture an independent full-table and device-JSON
readback in terminal 2 while BMv2 still runs. The `CP7_PID` variable comes from step 3.

```bash
.venv/bin/python -m evaluation.verify snapshot "$CP7_MODE" "$CP7_PID" \
  "$CP7_LIVE/switch-after.json" &&
.venv/bin/python -m evaluation.verify check "$CP7_RUN" --repeat "$CP7_REPEAT"
```

Expect `verification.json` under `repeat-001` (or the selected repeat).
Static verifies the per-detector hash assignment using successful send counts.
RR verifies the expected slot totals. Balanced DynoHash requires fresh
telemetry and zero migration attempts or ownership changes. Imbalanced
DynoHash requires one automatic decision, one state transaction and one MODIFY,
source export and destination import proof, and matching ownership for all 64
entries. The check requires the same BMv2 process and pipeline throughout.
Post-send state must contain exported history plus new destination packets.
Per-detector observations and finalized aggregation totals must agree on
fresh capture totals in the measured run, with active aggregation before and
after the migration. The controller journal retains the imported packet, byte and
flow-bin proof. Copy the topology's printed BMv2 log path into review notes.

The observer rejects a repeat if the successful send count for any fixture
flow differs from its schedule by more than 2%. The observer writes
`repeat-NNN/record.json` on success or `failure.json` if an error occurs after
it opens the repeat. The sender writes `sender-failure.json` if it fails after
claiming the attempt. Inspect it alongside `sender.log`, `observer-attempt.json`,
`sender-ready.json`, `measurement-start.json` and `sender-started.json`.
Failed verification leaves the original record available for diagnosis.

After a failed repeat, complete step 7 before archiving. Move only the
failed repeat's directories into a new archive. Keep the manifest, fixtures,
settings, completed repeats and previous archives in place. Restart at step 1
with fresh services and the same repeat selection.

```bash
CP7_FAILED_REPEAT="$CP7_RUN/repeat-$(printf '%03d' "$CP7_REPEAT")"
mkdir -p "$CP7_ROOT/failed-attempts"
CP7_ARCHIVE="$(mktemp -d "$CP7_ROOT/failed-attempts/$CP7_MODE-$CP7_WORKLOAD-$(printf '%03d' "$CP7_REPEAT")-XXXXXX")" &&
  (
    if [ -d "$CP7_FAILED_REPEAT" ]; then mv -- "$CP7_FAILED_REPEAT" "$CP7_ARCHIVE/" || exit 1; fi
    if [ -d "$CP7_LIVE" ]; then mv -- "$CP7_LIVE" "$CP7_ARCHIVE/" || exit 1; fi
  )
```

### 7. Shut down and reset

After saving evidence, stop only the foreground services started for this run
in terminals 3, 4, 6 and 7. On failure, also stop the controller in terminal 5
if it was started. In terminal 1, wait for the sender to exit before stopping
the detector handles and exiting Mininet. BMv2, its interfaces and its
management bridge are owned by that topology. Leave unrelated processes and
interfaces alone.

```text
py str(cp7_sender.is_alive())
```

Continue once this prints `False`, or if the sender was never queued.
A queued sender exits at its startup timeout if the observer was never started.

```text
px cp7_d1.terminate()
px cp7_d2.terminate()
px cp7_d3.terminate()
py (cp7_d1.wait(timeout=5), cp7_d2.wait(timeout=5), cp7_d3.wait(timeout=5))
exit
```

Verify the topology has exited and its resources are gone. Repeat from step 1
with new services and a new empty BMv2 instance for each repeat, including
repeats of the same mode. This clears the RR cursor, ownership, detector
history, controller budget and collector and aggregator counters.

```bash
ip link show dev dh-mgmt-br
pgrep -af '[s]imple_switch_grpc'
ss -lnt
```

## Compare the results

After reviewing each repeat, use only the verified records for the comparative
analysis. The command below selects repeat records that have a successful
verification file. Compare actual repeat counts with the planned three per cell.

```bash
mapfile -t cp7_records < <(find "$CP7_ROOT" -mindepth 3 -maxdepth 3 -type f -path '*/repeat-*/verification.json' -print |
  sort | sed 's|/verification.json$|/record.json|')
MPLBACKEND=Agg .venv/bin/python -m evaluation.analyze \
  --output "$CP7_ROOT/derived" "${cp7_records[@]}"
```

The derived directory contains `summary.csv`, `summary.json`, per-run SVGs
and workload comparison SVGs. It reports detector packet rate, captured
Ethernet byte throughput, Jain fairness, delivery ratio, process CPU cores
and sampled RSS, migration counts and timing, and aggregation completeness.
Rates span the full measurement interval including idle margins. The observer
scrapes endpoints sequentially at roughly one-second intervals. CPU and RSS
measure detector processes. Queue use, packet capture drops and hardware
utilization are unavailable. JSON represents unavailable values as null and
CSV as empty fields. The fixed-mode fixture observes zero migrations.
Report the full-run and time-resolved load separately when discussing the
effect of the migration.

## Automated tests

From the repository root with the virtual environment active and fresh hash evidence generated as above:

```bash
(
  set -eu
  export DYNOHASH_HASH_EVIDENCE="$CP7_ROOT/hash-evidence.json"
  export PYTHONDONTWRITEBYTECODE=1 MPLBACKEND=Agg
  export MPLCONFIGDIR="$(mktemp -d)"
  for suite in controller detectors adaptive state aggregation evaluation; do
    python -m unittest discover -s "tests/$suite" -v
  done
  PYTHONPYCACHEPREFIX="$(mktemp -d)" \
    python -m compileall -q controller detectors aggregation traffic evaluation tests tools
  python -m pip check
  promtool check config monitoring/prometheus/prometheus.yml
)
```

Run these on a host that permits local loopback sockets. The unit tests start temporary HTTP servers but do not start Mininet or send live evaluation traffic.

## Troubleshooting and limitations

- If the topology cannot start, inspect the printed BMv2 log path and check for existing interface, bridge and port users. Exit the owning topology normally. The fresh-switch initializer is only for a newly started empty switch.
- If the controller cannot gain P4Runtime primary status, close other P4Runtime clients. A write error can leave ownership uncertain. Stop the controller, inspect the actual table and the journal, and use the [state recovery procedure](docs/technical-reference.md#state-transfer-and-recovery).
- If detectors are stale, inspect their captured logs, verify that the data and management interfaces are up, and check the collector and aggregator endpoints before starting the sender. If hash fingerprints differ, regenerate evidence for the installed artifacts and reserve a fresh run.
- If the observer or sender times out, check the attempt files and confirm both terminals use the same reservation, repeat, and switch. Start the observer immediately after queuing the sender.
- If Grafana has no data, check Prometheus targets and the loopback data source URL. The controller target is expected to be down for fixed baselines. Check that the dashboard time range includes the run.

DynoHash measures one software lab topology. Stateful hash forwarding preserves affinity at bucket granularity. A single large flow cannot be split across detectors in this mode. Packet round-robin distributes packets independently of flow affinity. The prototype uses volume heuristics, with no automated mitigation or established real-world detection accuracy. The benign workloads compare forwarding modes at the scheduled rate. They establish neither production-scale performance nor maximum detector capacity.

State transfer is best-effort. Packets observed by the source after export and before cutover can be absent from the imported history. Capture loss, scheduling, and clock changes can affect observation and window totals. The implementation provides no lossless or atomic cutover, exactly-once accounting guarantee, or complete detector crash recovery. Queue depth, capture drops, and hardware utilization are unavailable. Management APIs assume an isolated lab.

## References and team

- Xiao et al., *DDoS Detection at the Scale of One Hundred Tbps*, NSDI 2026. Canopy is the system described in the paper. [USENIX proceedings](https://www.usenix.org/conference/nsdi26/presentation/xiao)
- Canadian Institute for Cybersecurity, University of New Brunswick, *CIC-DDoS2019*. The retained [capture inventory](docs/evidence/checkpoint7-dataset-inventory.json) supports offline characterization. The live benign fixtures are generated independently. [Official dataset](https://www.unb.ca/cic/datasets/ddos-2019.html)

**CSE 5472** · Raghav Jagan, Stevie Rajesh, Srinivas Sankaranarayanan
