# Checkpoint 6 — Centralized detection and monitoring

**Verified in live integration.** All seven automated live scenarios and manual
Grafana dashboard verification passed in the lab.

The global detector combines newly captured IPv4 TCP/UDP observations for each
destination across d1, d2, and d3. Local detection and collector telemetry
continue to drive diagnostics and the Checkpoint 4 controller. Checkpoint 5
continues to coordinate bucket-local state transfer. Global alerts are advisory.
Dataset replay and experimental evaluation are Checkpoint 7.

```mermaid
flowchart LR
    H[h1] --> S[BMv2]
    S --> D[d1 / d2 / d3 capture]
    D -->|rolling telemetry| T[Collector]
    T --> C[Adaptive controller]
    C -->|P4Runtime| S
    D -->|aligned observations| A[Aggregator and global alerts]
    C <-->|state management API| D
    P[Prometheus] -->|scrape| D
    P -->|scrape| C
    P -->|scrape| A
    G[Grafana] -->|queries| P
```

All arrows except h1 → BMv2 → capture are control or monitoring links.
Prometheus, Grafana, the collector, and the aggregator run in the VM root namespace.

## API contract

Send JSON to `POST /api/v1/observations` on the aggregator from the detector's
configured management IP. Report schema v1 example:

```json
{
  "schema_version": 1,
  "detector_id": "d1",
  "session_id": "4aa4e208-947b-4b20-81b1-a7381c025cad",
  "sequence_number": 1795780800,
  "window_start": 1795780800,
  "window_end": 1795780801,
  "truncated": false,
  "victims": [
    {"victim_ip": "10.0.1.100", "packets": 60, "bytes": 4440, "tcp_packets": 0, "udp_packets": 60}
  ]
}
```

- The UUID identifies the detector process. The sequence is the epoch-aligned
  start divided by window width. One report per detector and window is admitted.
  Exact retries of retained reports return HTTP 200 with `status=duplicate`.
  New reports return 200 with `status=accepted`. Conflicting open-window reports,
  invalid data and incorrect source addresses return 400. Late unrecognized
  reports return 409 with `status=late`. Neither a duplicate nor a late report
  changes totals.
- Windows are half-open `[start,end)` in integer Unix seconds. The detector assigns
  the instant it processes an accepted frame. Counts use original destination IP
  and captured Ethernet bytes. Same-VM network namespaces share the clock. The
  detector and aggregator both start at their next full aligned window. A
  restarted detector supplies a new UUID and resumes with the next full window.
- The reporter rotates independent counters and sends bounded pending reports on
  its own thread. An empty `victims` list confirms that a reporting detector
  observed zero supported packets in that window. Rows over the victim limit
  mark the report truncated. Transient failures retain the same payload and ID
  until acknowledged, rejected or evicted. HTTP requests have timeouts.
- Lateness is measured at the aggregator. Each window closes at `end + grace`;
  out-of-order arrivals before its deadline count normally. A window with any
  missing detector or truncated report is incomplete. Observed traffic is a lower
  bound. Incomplete below-threshold windows have verdict `indeterminate`. A
  complete below-threshold window has verdict `below_threshold`.
- A victim whose aggregate packet rate or optional byte rate meets its threshold
  yields `threshold_exceeded` and an alert subject to per-victim cooldown. Alerts
  include `alert_id`, `victim_ip`, `detected_at` (decision deadline), window bounds,
  packet/byte/protocol counts, `rules`, `classification`, contributing detectors,
  missing and truncated detectors, and `complete`. Details appear in the API and
  structured aggregator logs.
- Capture feeds the observation counters directly. The Checkpoint 5 import path
  merges only bucket-local statistics. Export, repeated commit and imported
  history cannot increment observation counters. The aggregator keeps its own
  bounded history and never reads Checkpoint 5 snapshots.

| Endpoint | Response |
| --- | --- |
| `GET /health` | Process health |
| `GET /api/v1/status` | Expected detector IDs, latest accepted window end per detector, staleness, next finalization cursor and counters |
| `GET /api/v1/windows` | Retained finalized window summaries |
| `GET /api/v1/windows?start=<unix-seconds>` | Full window with unique reports and per-victim sums, or 404 |
| `GET /api/v1/alerts` | Up to 1,024 newest emitted global alert records in chronological order |
| `GET /metrics` | Prometheus exposition |

A detector becomes stale when there is no accepted report or the most recent
accepted window end is older than a window plus grace. Window completeness is
computed independently of this health view. The lab HTTP APIs use management IPs
and source checks. Access assumes isolation of the management network.

## Configuration and metrics

`config/checkpoint6.json` lists d1/d2/d3, a 1-second reporting and detection window,
2-second grace, 60 retained windows, 256 victims per report, four pending reports
per detector, 0.5-second HTTP timeout, 1,500 PPS global threshold, disabled global
byte-rate rule, and 10-second cooldown. Epoch window width is the reporting
interval. The collector uses 8080 and state transfer uses 8091 by default.

| Service | Address |
| --- | --- |
| Aggregator API and metrics | `172.18.50.1:8092` |
| Detector metrics | `172.18.50.11:9106`, `172.18.50.12:9106`, `172.18.50.13:9106` |
| Controller metrics | `172.18.50.1:9107` |
| Prometheus UI/API | `127.0.0.1:9091` |
| Grafana | `127.0.0.1:3000` |

Detector addresses come from `config/dynohash.json`. Update Prometheus targets
when changing addresses or ports and update the Grafana data source when changing
the Prometheus listener. Detector and controller opt in with
`--aggregation-config`. Keep all reporters and the aggregator on the same config.
Use Prometheus scrape labels for detector identity. Victim IPs, session IDs and
migration IDs never label metrics.

| Prefix | Names | Type and semantics |
| --- | --- | --- |
| `dynohash_detector_` | `available` | Gauge, endpoint alive. Use Prometheus `up` to detect unreachable endpoints. |
| | `observed_packets_total`, `observed_bytes_total` | Counters, all accepted captures |
| | `packets_per_second`, `bytes_per_second` | Gauges, local rolling rates |
| | `local_alerts_total`, `reports_sent_total`, `report_failures_total` | Counters, emitted local alerts, acknowledged reports and failed delivery attempts |
| | `state_requests_total` | Counter by fixed `operation`, successful state API requests including retries |
| `process_` | `cpu_seconds_total`, `resident_memory_bytes`, `virtual_memory_bytes` | Native Linux detector process metrics. CPU utilization derives from the CPU seconds rate in cores. |
| `dynohash_controller_` | `available`, `buckets`, `load_pps`, `telemetry_age_seconds`, `overloaded` | Gauges. Except availability, series use a fixed `detector` label. Ownership is last verified. Overload identifies the adaptive imbalance source. Unknown values are absent or NaN. |
| | `migrations_total`, `migration_active`, `migration_duration_seconds` | Counter by `outcome` (attempt/success/failure), gauge and histogram. Adaptive live transaction includes readback verification. The test worker measures its forward transaction. |
| `dynohash_aggregator_` | `reports_received_total`, `reports_accepted_total`, `reports_duplicate_total`, `reports_invalid_total`, `reports_late_total` | Counters, receipt and disposition |
| | `windows_total` | Counter by `status` (complete/incomplete) |
| | `packets_total`, `bytes_total`, `alerts_total` | Counters, finalized observed traffic and emitted global alerts |
| | `available`, `expected_detectors`, `reporting_detectors`, `report_age_seconds` | Gauges. Age is labeled by expected `detector` and is NaN before first receipt. |

Queue and capture-drop metrics are unavailable. Process CPU and memory metrics
are separate from Checkpoint 3 telemetry. The dashboard includes global alert
counts over the past minute. Detailed alert records come from the API.

## Install and start

Run regular-terminal commands from the repository root. The detector, aggregator
and controller worker use the project virtual environment with
`prometheus-client==0.22.1`. The Mininet CLI runs under `/usr/bin/python3`, so an
integration harness invoked there via `runpy` uses system Python. The tested
Ubuntu system package provides `prometheus-client` 0.9.0.

In a regular Ubuntu terminal, install and verify dependencies:

```bash
.venv/bin/python -m pip install -r tools/p4runtime-requirements.txt
sudo apt-get install -y python3-prometheus-client
.venv/bin/python -c "import prometheus_client; print(prometheus_client.__file__)"
sudo /usr/bin/python3 -c "import prometheus_client; print(prometheus_client.__file__)"
```

At the existing **Mininet CLI** prompt, verify the interpreter and import path:

```text
py __import__('sys').executable
py __import__('prometheus_client').__file__
```

Installing the system package resolved the initial import blocker while Mininet
and BMv2 stayed running. All seven automated live scenarios passed afterward.

For missing native monitoring packages, install with approval using
`sudo apt-get install prometheus` and `sudo apt-get install grafana` after adding
the signed Grafana OSS repository. Use the installed binaries in foreground lab
instances. Package installation and service management require sudo. The lab
monitoring processes run as an ordinary user.
[Grafana installation](https://grafana.com/docs/grafana/latest/setup-grafana/installation/debian/)

1. In a regular terminal, reuse an existing DynoHash topology. To start a new
   isolated lab session, run `sudo /usr/bin/python3 tests/topology/dynohash_detectors.py`.
   Provision only a new empty switch in another regular terminal using
   `PYTHONPATH=. .venv/bin/python tools/initialize_checkpoint2.py --new-empty-switch`.
   Confirm 64 valid entries with `.venv/bin/python -m controller.cli verify`.
   Coordinate exclusive use of P4Runtime before starting the controller or live exercise.
2. Follow the [Checkpoint 5 parity setup](checkpoint5.md#1-generate-build-specific-evidence-without-touching-the-switch)
   and create `/tmp/dynohash-checkpoint5-lab.json` as described there for the migration
   exercise. In separate regular terminals, start the collector and aggregator.
   For normal monitoring use `config/checkpoint6.json` throughout. For the live
   exercise write a separate config with the documented demonstration threshold.

```bash
.venv/bin/python - <<'PY'
import json
from pathlib import Path
settings = json.loads(Path('config/checkpoint6.json').read_text())
settings['threshold_pps'] = 45
with Path('logs/checkpoint6-demo.json').open('x') as output:
    output.write(json.dumps(settings, indent=2) + '\n')
PY
```

```bash
.venv/bin/python -m detectors.collector --bind 172.18.50.1 --port 8080
```

```bash
.venv/bin/python -m aggregation.server --config logs/checkpoint6-demo.json
```

3. Start one detector per namespace at the **Mininet CLI** prompt. Check for
   existing detectors first and avoid duplicate processes. Enter each `px`
   command as a single line. Use the `d1`, `d2`, and `d3` host objects directly
   because the Mininet CLI execution scope can prevent comprehensions from
   resolving `net`. The `--allow-observation-test-pause` flag is only for
   controlled integration testing. For normal monitoring, omit the flag and
   use `config/checkpoint6.json` consistently for detectors, the aggregator,
   and any adaptive controller.

```text
px import subprocess
px cp6_d1 = d1.popen(['.venv/bin/python', '-m', 'detectors.minimal_detector', '--server-id', 'd1', '--interface', 'd1-eth0', '--state-config', '/tmp/dynohash-checkpoint5-lab.json', '--aggregation-config', 'logs/checkpoint6-demo.json', '--allow-observation-test-pause'], stdout=open('logs/checkpoint6-d1.log', 'a'), stderr=subprocess.STDOUT)
px cp6_d2 = d2.popen(['.venv/bin/python', '-m', 'detectors.minimal_detector', '--server-id', 'd2', '--interface', 'd2-eth0', '--state-config', '/tmp/dynohash-checkpoint5-lab.json', '--aggregation-config', 'logs/checkpoint6-demo.json', '--allow-observation-test-pause'], stdout=open('logs/checkpoint6-d2.log', 'a'), stderr=subprocess.STDOUT)
px cp6_d3 = d3.popen(['.venv/bin/python', '-m', 'detectors.minimal_detector', '--server-id', 'd3', '--interface', 'd3-eth0', '--state-config', '/tmp/dynohash-checkpoint5-lab.json', '--aggregation-config', 'logs/checkpoint6-demo.json', '--allow-observation-test-pause'], stdout=open('logs/checkpoint6-d3.log', 'a'), stderr=subprocess.STDOUT)
py (cp6_d1.poll(), cp6_d2.poll(), cp6_d3.poll())
px cp6_detectors = {'d1': cp6_d1, 'd2': cp6_d2, 'd3': cp6_d3}
```

Expect `(None, None, None)` from the poll command. In a regular Ubuntu terminal,
verify management-plane health:

```bash
curl --noproxy '*' -fsS http://172.18.50.1:8092/health
curl --noproxy '*' -fsS http://172.18.50.1:8092/api/v1/status
curl --noproxy '*' -fsS http://172.18.50.1:8080/api/v1/telemetry
```

4. Start the adaptive controller in a regular terminal in dry-run mode and inspect
   decisions and ownership metrics. A live deployment requires both Checkpoint 4
   opt-in flags and an enabled state config for Checkpoint 5 transfer. Stop this
   process with Ctrl-C before running the live harness, which binds the same
   metrics address and runs its own single P4Runtime worker.

```bash
.venv/bin/python -m controller.adaptive_cli --iterations 600 --aggregation-config logs/checkpoint6-demo.json --state-config /tmp/dynohash-checkpoint5-lab.json
```

5. In a regular terminal validate and start a Prometheus instance. Use a new
   storage directory to preserve earlier evidence. Its HTTP port differs from
   BMv2 Thrift's 9090.

```bash
promtool check config monitoring/prometheus/prometheus.yml
prometheus --version
prometheus --config.file=monitoring/prometheus/prometheus.yml \
  --web.listen-address=127.0.0.1:9091 \
  --storage.tsdb.path="$(mktemp -d "$PWD/logs/checkpoint6-prometheus-XXXXXX")" \
  --storage.tsdb.retention.time=1d
```

6. In another regular terminal start native Grafana OSS, using repository
   provisioning and an isolated data directory. Use `grafana-server` on older
   installations that provide that executable instead of `grafana server`.
   If a Grafana service already occupies port 3000, coordinate that listener or
   use a different port for the manual browser check. [Grafana provisioning](https://grafana.com/docs/grafana/latest/administration/provisioning/)

```bash
grafana --version
export DYNOHASH_GRAFANA_DASHBOARDS="$PWD/monitoring/grafana/dashboards"
export GF_PATHS_PROVISIONING="$PWD/monitoring/grafana/provisioning"
export GF_PATHS_DATA="$(mktemp -d "$PWD/logs/checkpoint6-grafana-XXXXXX")"
export GF_PATHS_LOGS="$GF_PATHS_DATA/log"
export GF_PATHS_PLUGINS="$GF_PATHS_DATA/plugins"
export GF_SERVER_HTTP_ADDR=127.0.0.1
export GF_SERVER_HTTP_PORT=3000
grafana server --homepath /usr/share/grafana
```

### Monitoring endpoints

| View | URL |
| --- | --- |
| Prometheus classic targets | [Classic targets](http://127.0.0.1:9091/classic/targets) |
| Prometheus targets API | [Targets API](http://127.0.0.1:9091/api/v1/targets) |
| Prometheus readiness | [Readiness](http://127.0.0.1:9091/-/ready) |
| Grafana frontend | [Grafana](http://127.0.0.1:3000) |
| DynoHash dashboard | [DynoHash Overview](http://127.0.0.1:3000/d/dynohash-overview) |
| Grafana Prometheus data source | [DynoHash Prometheus](http://127.0.0.1:3000/connections/datasources/edit/dynohash-prometheus) |
| Grafana Explore | [Explore](http://127.0.0.1:3000/explore) |

The tested Ubuntu Prometheus package (`2.31.2+ds1-1ubuntu1.22.04.3`) uses
`/classic/targets`. Other installations may serve a different frontend path.
Use the targets API to check scrape health independently of the frontend.
Keep the Prometheus listener on 9091 because BMv2 uses 9090 for Thrift.

The temporary integration controller worker exposes metrics during the run.
Once it exits, four of the five targets are expected to remain up (80% system
availability) while the other services stay running. Retained controller samples
remain queryable in Prometheus and Grafana by selecting a time range covering
the run.

### Stop processes started for the lab

Stop foreground service instances with Ctrl-C in their own terminals. For only
the detector processes started above, use the **Mininet CLI**:

```text
px cp6_d1.terminate()
px cp6_d2.terminate()
px cp6_d3.terminate()
py cp6_d1.wait(timeout=5)
py cp6_d2.wait(timeout=5)
py cp6_d3.wait(timeout=5)
```

Use `exit` in the Mininet CLI only when you intend to stop that topology. Preserve
the log directories and evidence from the harness.

## Verify

### Automated checks (regular terminal)

```bash
for suite in controller detectors adaptive state aggregation; do
  .venv/bin/python -m unittest discover -s "tests/$suite" -v || exit 1
done
PYTHONPYCACHEPREFIX=/tmp/dynohash-checkpoint6-pyc .venv/bin/python -m compileall -q aggregation controller detectors tests
.venv/bin/python -m json.tool config/checkpoint6.json >/dev/null
.venv/bin/python -m json.tool monitoring/grafana/dashboards/dynohash-overview.json >/dev/null
promtool check config monitoring/prometheus/prometheus.yml
git diff --check
```

### Integration (existing root Mininet CLI)

Use the demo config above with default Checkpoint 3 local thresholds and no
unrelated data traffic. Start the collector, state-enabled detectors, aggregator,
Prometheus and Grafana. Stop other P4Runtime owners and leave the switch running.
The harness will briefly toggle observation reporting on d3 using SIGUSR1,
enabled explicitly by the detector test flag. It continues capturing traffic.
The harness also migrates one bucket and restores it using the existing
Checkpoint 5 workflow. Run the following at the `mininet>` prompt.

```text
py __import__('runpy').run_path('tests/topology/checkpoint6_aggregation.py')['exercise'](net, state_config='/tmp/dynohash-checkpoint5-lab.json', aggregation_config='logs/checkpoint6-demo.json', allow_live=True)
```

Read `logs/checkpoint6-live-*/report.json` and referenced logs for each run.
Use `sudo cat <report-path>` in a regular terminal for root-owned evidence.
A failed required check yields FAILED. Unavailable infrastructure or pending
manual Grafana evidence keeps the rehearsal BLOCKED.
Compare expected and observed values in these cases:

1. **Baseline** — 64 assignments, validated pipeline, detector endpoint metrics,
   controller endpoint, aggregator health, complete empty window.
2. **Normal** — small test stream, transmitted and observed packets recorded
   separately, complete windows and no threshold crossing.
3. **Distributed** — three verified five-tuples, one per owner, about 25 PPS
   each for one victim. The global threshold is 45 PPS. Complete aggregated
   window exceeds that threshold with all three contributing. Local alert counters
   stay unchanged under the default 1,000 PPS threshold.
4. **Duplicate** — replay from the original detector namespace, duplicate counter
   increases by one and finalized sums and alert records remain identical.
5. **Missing** — live observations continue from d1 while d3 reporting is
   paused. Missing d3 yields an incomplete window, then complete windows resume.
6. **Migration** — state export/import and verified switch MODIFY, post-import
   quiet windows do not accumulate additional observations, destination
   subsequently observes the stream, ownership is restored, and BMv2 PID
   remains the same. The nested Checkpoint 5 evidence records continuity.
7. **Prometheus** — five healthy targets, traffic/alert/migration query increases,
   and live API evaluation of the dashboard's PromQL. Evidence is saved in
   `prometheus.json`. A separate regular terminal can inspect
   `curl -fsS http://127.0.0.1:9091/api/v1/targets`.
8. **Grafana (manual)** — open `http://127.0.0.1:3000/d/dynohash-overview`
   in the VM browser and sign in. In Connections → Data sources, confirm
   DynoHash Prometheus is healthy via Save & test if editable or use Explore
   to query `up{job=~"dynohash-.*"}`. Open the dashboard, select the last
   15 minutes and check the required panels during the exercise. Five targets
   should be up while the harness owns the worker, bucket counts should sum
   to 64, and traffic, global alerts and successful migration should increase.
   The windows panel should show incomplete windows during the suppression
   test. An idle local alert series can stay at zero. The migration duration
   panel needs a migration sample. Save a screenshot and the Grafana/Prometheus
   versions alongside the harness report. The harness records Grafana health and
   leaves visual verification skipped. Treat the overall result as blocked until
   this manual evidence has been reviewed.

For a dedicated Checkpoint 5 live rerun, stop other P4Runtime owners and use
`py __import__('runpy').run_path('tests/topology/checkpoint5_state.py')['exercise'](net, state_config='/tmp/dynohash-checkpoint5-lab.json', allow_live=True)`.
For Checkpoint 4 use the separate topology exercise from
[Checkpoint 4](checkpoint4.md#existing-mininet-end-to-end-procedure), in a lab
session prepared for that procedure.

## Recorded results

The lab regression passed all 143 tests with zero failures and zero skips
(23 controller, 26 detector, 44 adaptive, 35 state, and 15 aggregation).
The seven automated live scenarios passed, and manual Grafana verification
passed. The harness records manual Grafana verification separately from the
automated checks. Its machine-generated report can retain the BLOCKED status
pending external review.

- The successful experiment recorded 280 detector-observed packets and 280
  aggregator-observed packets.
- Distributed detection generated one global alert and zero local alerts.
- Grafana showed successful migration and migration duration metrics.
- Grafana showed detector process CPU utilization from Prometheus even though
  CPU fields in the controller's telemetry reports were unavailable.
- Historical incomplete windows remain visible after reporting resumes. Use
  current detector freshness and recent windows to assess ongoing reporting.

Earlier blocked reports remain under `logs/checkpoint6-live-*/`, including
`logs/checkpoint6-live-n7jd_qim/report.json` from the restricted-shell probe.
The earlier local test run passed 142 tests and skipped the native `promtool`
check. These results are historical.

## Limitations

Clock steps and scheduling delays can affect window assignment. Delivery is
best-effort. Pending-report eviction and expired deliveries appear as incomplete
windows. Very long suspensions retain only recent and pending windows. Detection
cooldown is in-memory and bounded to 4,096 victim identities. Short bursts crossing
a boundary can fall below both window thresholds. Aggregator restart clears
retained reports, alerts and counters. The collector and status API keep recent
evidence in memory and do not provide durable accounting.

Queue depth and packet-drop telemetry remain unavailable. Migration remains
best-effort with a forwarding cutover. Generated packets and accepted capture
counts can differ. The controlled migration experiment does not establish
lossless migration under sustained traffic. Combined automatic adaptive bucket
selection and live state transfer still require end-to-end verification in CP7.
Scraping, JSON encoding and extra per-frame counting consume CPU and memory.
This design targets the isolated lab workload.
