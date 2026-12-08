# Checkpoint 7 evaluation and live runbook

**Acceptance pending.** The evaluation tools and benign workloads are implemented.
Offline checks cover both P4 builds, attribution, dataset inventory, decision logic,
aggregation and scoring. No CP7 live run or Grafana demonstration has been reviewed.
Prior checkpoint evidence remains in its original locations.

## 1. Terminal 2 · Environment and offline evidence

Run all regular-terminal commands from the repository root. Use the existing
Python 3.10 virtual environment. On the restored VM, install from the pinned
requirements only if the environment needs dependency reconciliation.

```bash
.venv/bin/python --version
.venv/bin/python -m pip install -r tools/evaluation-requirements.txt
.venv/bin/python -m pip check
.venv/bin/python -c 'import grpc, matplotlib, prometheus_client'
/usr/bin/python3 -c 'import mininet, prometheus_client.parser'
command -v p4c-bm2-ss simple_switch_grpc g++ ip curl promtool prometheus
command -v grafana || command -v grafana-server
```

On Ubuntu, the system Python imports are supplied by `mininet` and
`python3-prometheus-client`. Install missing packages on the lab VM only when
authorized. CP5 parity also requires the native BMv2 headers and libraries,
`g++`, `libgmp-dev`, `libjsoncpp-dev` and `libxxhash-dev`. See the native
[CP5 oracle setup](checkpoint5.md#1-generate-build-specific-evidence-without-touching-the-switch)
and [CP6 monitoring setup](checkpoint6.md#install-and-start). The system
Prometheus client is for the Mininet harness. Services and automated tests use the
virtual environment. Scapy 2.8.0 is an optional packet-inspection tool. The current
detector, fixture sender, tests and inventory use standard-library packet parsing
or sockets and require no Scapy installation.

Build both variants before starting a topology. The hash test build below checks
the CRC32 layout and P4Info without overwriting parity-fingerprinted artifacts.
The rebuilt hash JSON differs from the shipped JSON in source locations and
compiler-generated names. This procedure provisions the shipped JSON, whose
exact bytes are covered by the fresh oracle evidence. To intentionally adopt a
new hash build, build
with the same command targeting `p4/dynohash.json` and `p4/dynohash.p4info.txt`,
then generate and verify new parity evidence before reserving runs. Rebuild RR
with its own output paths and preprocessor flag.

```bash
export CP7_ROOT="$HOME/dynohash-results/checkpoint7-final"
mkdir -p "$CP7_ROOT"
check_build=$(mktemp -d)
p4c-bm2-ss --p4v 16 --p4runtime-files "$check_build/dynohash.p4info.txt" \
  -o "$check_build/dynohash.json" p4/dynohash.p4
.venv/bin/python -c 'import sys; from detectors.bucket_hash import check_layout; check_layout(sys.argv[1])' "$check_build/dynohash.json"
cmp "$check_build/dynohash.p4info.txt" p4/dynohash.p4info.txt
make checkpoint7-round-robin
export DYNOHASH_HASH_EVIDENCE="$PWD/logs/checkpoint7-hash-20261128-221023.json"
.venv/bin/python -c 'import os; from detectors.bucket_hash import verify_evidence; print(verify_evidence(os.environ["DYNOHASH_HASH_EVIDENCE"]))'
```

If any relevant hash artifact changed, create a new evidence file and keep all
old files. Expect 10,107 matches across 64 buckets. Regenerate run reservations
against the new evidence. State-enabled runs additionally verify the actual
device JSON.

```bash
export DYNOHASH_HASH_EVIDENCE="$PWD/logs/checkpoint7-hash-$(date +%Y%m%d-%H%M%S).json"
.venv/bin/python tools/verify_checkpoint5_hash.py --output "$DYNOHASH_HASH_EVIDENCE"
.venv/bin/python -c 'import os; from detectors.bucket_hash import verify_evidence; print(verify_evidence(os.environ["DYNOHASH_HASH_EVIDENCE"]))'
```

### Offline dataset

The original 200,000,099-byte capture is at
`~/dynohash-datasets/cicddos2019/raw/SAT-01-12-2018_0750`. Keep it at its
original checksum and retain the [inventory](evidence/checkpoint7-dataset-inventory.json).
The inventory recorded 348,491 records, 348,441 supported TCP/UDP packets,
111,519 directional five-tuples, and 5.210766 seconds. The predicted initial
static assignments contain 119,692 packets on d1, 115,124 on d2 and 113,625
on d3. At 34.35%, 33.04% and 32.61%, the capture provides a near-uniform
offline baseline. Its capture provenance and labels are unverified. Keep its
use to offline characterization and hash-distribution analysis.

```bash
printf '%s  %s\n' \
  796fcbec2fa5d6e1f356e3a2bc14b625f94fac121454af3307bb212acde7da80 \
  "$HOME/dynohash-datasets/cicddos2019/raw/SAT-01-12-2018_0750" | sha256sum -c -
.venv/bin/python -m traffic.preprocess inventory --evidence "$DYNOHASH_HASH_EVIDENCE" \
  --output "$CP7_ROOT/inventory.json"
```

## 2. Terminal 2 · Reserve the comparisons

Use a new results root for each evaluation round. Create the state-enabled
configuration once. Its absolute journal path is unique to that evaluation
round. Use the default disabled config for fixed forwarding modes.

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

Both fixtures offer 720 UDP packets/s for 24 seconds from h1's isolated data
port through BMv2. Balanced uses three distinct hash buckets sized 240 PPS each
with one per detector. Imbalanced uses four distinct buckets sized 240, 240,
210 and 30 PPS for initial detector loads of 480, 210 and 30 PPS. The
controller chooses the bucket and destination using fresh telemetry and
observed counter rates. The nominal improvement under default policy is to
240, 210 and 270 PPS. These rates are inputs and predictions. Use the sender
receipt and detector observations for actual values.

After sender readiness, the observer runs for approximately 42 seconds per
repeat including 5 seconds warm-up, 34 seconds measurement and 3 seconds
drain, plus endpoint latency.
Budget 2–4 minutes per repeat including startup and review. Three repeats of
each mode and workload give 18 runs, about 13 minutes of observer time and
roughly 36–72 minutes including reset and review.

### Select the reservation before starting a repeat

For DynoHash imbalanced repeat 1, use the existing reservations selected
below and continue at step 3. The previous attempt is already archived.
For a new evaluation round, use the root created in steps 1 and 2.

Choose each of `static`, `packet-round-robin`, `dynohash`, each of
`balanced`, `imbalanced`, and each repeat number 1 through 3. Change only
these choices between repeats. Run this block from the repository root in
each numbered terminal.

```bash
export CP7_ROOT="$HOME/dynohash-results/checkpoint7-final-retry1"
export CP7_MODE=dynohash CP7_WORKLOAD=imbalanced CP7_REPEAT=1
export CP7_RUN="$CP7_ROOT/$CP7_MODE-$CP7_WORKLOAD"
export CP7_LIVE="$CP7_RUN/live-$(printf '%03d' "$CP7_REPEAT")"
export CP7_PIPELINE=hash CP7_STATE="$PWD/config/checkpoint5.json"
if [ "$CP7_MODE" = packet-round-robin ]; then export CP7_PIPELINE=packet-round-robin; fi
if [ "$CP7_MODE" = dynohash ]; then export CP7_STATE="$CP7_ROOT/state-enabled.json"; fi
```

## 3. Terminals 1 and 2 · Topology and initialization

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

## 4. Terminals 3 and 4 · Collector and aggregator

Terminal 3:

```bash
set -o noclobber
.venv/bin/python -m detectors.collector --bind 172.18.50.1 --port 8080 \
  > "$CP7_LIVE/collector.log" 2>&1
```

Terminal 4:

```bash
set -o noclobber
.venv/bin/python -m aggregation.server --config config/checkpoint6.json \
  > "$CP7_LIVE/aggregator.log" 2>&1
```

## 5. Terminal 1 · Detectors and readiness

At the **Mininet CLI**, enter one line per command. Each detector reads the
selected state config and the same CP6 config as the aggregator.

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

## 6. Terminal 5 · Adaptive controller for DynoHash only

Start the sole P4Runtime controller process after the baseline snapshot.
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

## 7. Terminals 6 and 7 · CP6 monitoring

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
`grafana-server --homepath /usr/share/grafana`. Verify the targets before the
run. Expect three detector targets plus the aggregator, and a fifth target
while the DynoHash controller is running. The controller target is down during
fixed-mode repeats. [Prometheus targets](http://127.0.0.1:9091/classic/targets)

## 8. Terminals 1 and 2 · Authorized experiment and verification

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
Per-detector observations and finalized aggregation totals must account for
fresh captures exactly once, with active aggregation before and after the
migration. The controller journal retains the imported packet, byte and
flow-bin proof. Copy the topology's printed BMv2 log path into review notes.

The observer rejects a repeat if the successful send count for any fixture
flow differs from its schedule by more than 2%. The observer writes
`repeat-NNN/record.json` on success or `failure.json` if an error occurs after
it opens the repeat. The sender writes `sender-failure.json` if it fails after
claiming the attempt. Inspect it alongside `sender.log`, `observer-attempt.json`,
`sender-ready.json`, `measurement-start.json` and `sender-started.json`.
Failed verification leaves the original record available for diagnosis.

After a failed repeat, complete **Reset** before archiving. Move only the
failed repeat's directories into a new archive. Keep the manifest, fixtures,
settings, completed repeats and previous archives in place. Restart at step 3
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

### Reset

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

Verify the topology has exited and its resources are gone. Repeat from step 3
with new services and a new empty BMv2 instance for each repeat, including
repeats of the same mode. This clears the RR cursor, ownership, detector
history, controller budget and collector and aggregator counters.

## 9. Terminal 2 · Results and final demonstration

After reviewing each repeat, use only the verified records for the comparative
analysis. The command below selects repeat records that have a successful
verification file. Compare actual repeat counts with the planned three per cell.

```bash
mapfile -t cp7_records < <(find "$CP7_ROOT" -name verification.json -print |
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

For a short demonstration, use the authorized imbalanced DynoHash run from
steps 3–8. Before sending, show the five healthy Prometheus targets and fresh
aggregator reports. While it runs, show detector PPS, ownership, migration
count and global volume in Grafana. Narrow the dashboard time picker to the
run and use the controller journal and post-run verification for the state
proof. Save the browser evidence and time range under the live evidence
directory. The default CP6 alert threshold stays at 1,500 PPS for these
720 PPS benign runs. [DynoHash Overview dashboard](http://127.0.0.1:3000/d/dynohash-overview)

## 10. Offline scoring and regression checks

The final offline run passed 158 tests (23 controller, 26 detector, 44 adaptive,
35 state transfer, 15 aggregation and 15 evaluation). Both P4 variants
compiled. Python compilation, configuration validation, Prometheus validation
and whitespace checks passed.

The observation-level fixture drives accepted CP6 reports at and below the
threshold and supplies invented victim-window labels solely for code tests.
The analysis aligns directional labels and explicitly timed receipts in
half-open windows, and accounts for unknown, ambiguous, incomplete and
excluded units separately. Precision, recall, F1 and false-positive rate
are available for defensible labeled inputs. There are no validated labels
or timing provenance for the captured dataset. This revised evaluation does
not establish live detection accuracy on labeled real-world DDoS traffic.

```bash
export PYTHONDONTWRITEBYTECODE=1 MPLBACKEND=Agg
export MPLCONFIGDIR="$(mktemp -d)"
for suite in controller detectors adaptive state aggregation evaluation; do
  .venv/bin/python -m unittest discover -s "tests/$suite" -v || break
done
PYTHONPYCACHEPREFIX="$(mktemp -d)" \
  .venv/bin/python -m compileall -q controller detectors aggregation traffic evaluation tests tools
promtool check config monitoring/prometheus/prometheus.yml
.venv/bin/python - <<'PYCONFIG'
import json
from pathlib import Path
from aggregation.config import load_config as load_aggregation
from controller.adaptive import load_settings
from controller.core import load_config
from detectors.bucket_state import load_state_config
from detectors.statistics import validate_config

load_config()
validate_config(json.loads(Path('config/checkpoint3.json').read_text()))
load_settings()
load_state_config()
load_aggregation()
PYCONFIG
git diff --check
```

State transfer is best-effort and rolling bins expire. The run verifies the
export/import proof at transfer time and continued cumulative state after
traffic. Hash forwarding retains flow affinity and cannot split an elephant
flow across detectors. Measurements on a single VM characterize this software
prototype at the tested configurations. CP7 acceptance requires successful
review of live static, RR and DynoHash trials, the combined automatic migration
trace, the comparative repeats and the Grafana demonstration.
