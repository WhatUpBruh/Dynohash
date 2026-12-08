# DynoHash technical reference

Start with the [README](../README.md) to set up the VM and run the demonstration.

## Forwarding and load decisions

Hash forwarding counts supported packets in one of 64 five-tuple buckets before
choosing the configured owner. The packet round-robin build advances a one-cell
cursor for each accepted packet. It still updates hash counters, so use detector
observations to measure round-robin delivery. The verifier checks the expected
slot totals from a fresh cursor. It has no per-packet egress trace.

The collector's `GET /api/v1/telemetry` supplies recent readings. The controller
requires fresh readings from all three detectors, usable counter deltas, and
agreement within the configured tolerance between switch and detector rates.
Different entry and exit thresholds stabilize an imbalance episode. The same
source and destination pair must remain eligible for the sustained interval.
Selection predicts the change in the maximum-minus-minimum detector load using
the measured rate of one movable bucket. Among qualifying buckets it favors
greater improvement, then lower traffic rate, then lower bucket ID. The live
path reconfirms the candidate and checks freshness before sending the write.

The ordinary controller validates the existing assignments and performs one
MODIFY with full-table readback. Only the fresh-switch initializer installs a
pipeline and inserts assignments. The controller stops on inconsistent
ownership or failed live transactions.

## State transfer and recovery

The state API binds to each detector's management IP when enabled. The
coordinator verifies the installed attribution evidence, live device JSON,
and agent identity. It journals a transfer UUID, exports one bounded bucket
snapshot, and stages it at the destination. After verifying the full table
following the write, it commits state, checks imported packet/byte/flow-bin
proof and retained totals, rechecks ownership, and finalizes the source.
The source keeps its history. The destination merges post-prepare observations
into the staged history. Global observation counters use fresh capture data
and stay separate from bucket import.

If a write or commit fails, retain the journal and stop the adaptive controller.
Use the same state config and the transfer UUID from the journal or event.

```bash
read -r -p 'Transfer UUID: ' TRANSFER_ID
python -m controller.cli list
python -m controller.state_cli status --state-config "$CP7_STATE" --transfer-id "$TRANSFER_ID"
```

If ownership already matches the intended full table, reconciliation can
finish the recorded transfer without sending another MODIFY. If ownership
matches the full original table, abort can clear staging for this UUID.
Use the command appropriate to the actual ownership and stop other writers
first. Both commands require access to the original state-enabled agents and
configuration. A reboot, expired proof, or unrelated table change can prevent
recovery.

```bash
python -m controller.state_cli reconcile --state-config "$CP7_STATE" \
  --transfer-id "$TRANSFER_ID" --allow-state-mutations
python -m controller.state_cli abort --state-config "$CP7_STATE" \
  --transfer-id "$TRANSFER_ID" --allow-state-mutations
```

## Observations and metrics

Detectors count accepted unfragmented IPv4 TCP/UDP captures, using captured
Ethernet bytes. Local telemetry rates divide by the measured duration of the
bounded rolling window. `byte_rate_bps` is in bits/s. The original telemetry
leaves per-bucket, CPU, queue, and drop values null. Separate Prometheus process
metrics provide sampled CPU and memory.

The global aggregator groups reports in half-open Unix-time windows and
finalizes each window after the grace period. Missing detectors and truncated
reports make a window incomplete. Below-threshold traffic in an incomplete
window is indeterminate. Duplicate and late reports do not add counts.
The lab uses management IPs and source checks for report delivery.

| Aggregator endpoint | Data |
| --- | --- |
| `GET /health` | Service health |
| `GET /api/v1/status` | Detector freshness and report status |
| `GET /api/v1/windows` | Retained summaries |
| `GET /api/v1/windows?start=<unix-seconds>` | Reports and victim totals for one finalized window |
| `GET /api/v1/alerts` | Retained volume alerts |
| `GET /metrics` | Prometheus metrics |

The `dynohash_detector_` metrics expose observed counts, rolling rates, and
report and state-operation counters. The `dynohash_controller_` metrics expose
ownership, load, freshness, and migration outcomes and durations. The
`dynohash_aggregator_` metrics expose report dispositions, window completeness,
finalized volumes, and global alert counts. Victim and transfer IDs are
available in results and API records outside Prometheus labels.

## Reading evaluation results

Compare matching workload groups using the verified repeat records. Read
full-window fairness and delivery alongside the time series, since idle
margins contribute to full-window rates. Sampled CPU cores and peak RSS refer
to detector processes. Successful sends and detector captures are different
measurement points. An incomplete window should remain visible in analysis.

The optional offline inventory has no role in launching the benign fixtures.
Given an independently obtained local capture directory, generate a separate
inventory with the same evidence used for the lab:

```bash
read -r -p 'Offline dataset root: ' DATASET_ROOT
python -m traffic.preprocess inventory --root "$DATASET_ROOT" \
  --evidence "$DYNOHASH_HASH_EVIDENCE" --output "$CP7_ROOT/inventory.json"
```

The retained [dataset inventory](evidence/checkpoint7-dataset-inventory.json)
documents one historical capture. Its provenance and labels are unverified.
The observation-level scoring helpers can align defensible timestamped labels
to victim windows and report unknown, ambiguous, incomplete, and excluded
units. The benign comparison does not measure real-world detection accuracy.
