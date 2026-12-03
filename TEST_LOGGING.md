# Logging Test ADJ (v3)

ADJv3 counterpart of `test-logging-chimera` at `44ccbef9`.
Both fixtures describe four boards, 32 telemetry measurements, 12 UDP data packets
and five orders, with the same packet IDs, field order, wire types, enum options,
periods, units, board IDs and network addresses.

## ADJv3 Metadata

- The 32 telemetry measurements have unique numeric IDs in `3000..3031`.
- Four separate command parameters have IDs `3032..3035`; there are 36 definitions in total.
- Each telemetry measurement retains its ADJv2 string ID as `alias`.
- Each board has a unique locally administered MAC address for the fixture.
- Board, packet, order and measurement IDs do not collide.

| Board | ID | IP | Fixture MAC |
| --- | --- | --- | --- |
| VCU | 11 | 127.0.0.3 | 02:00:00:00:00:0B |
| LCU | 12 | 127.0.0.4 | 02:00:00:00:00:0C |
| PCU | 13 | 127.0.0.5 | 02:00:00:00:00:0D |
| HVBMS | 14 | 127.0.0.6 | 02:00:00:00:00:0E |

## Measurement Mapping

| Board | Numeric ID | Alias / ADJv2 ID | Wire type |
| --- | --- | --- | --- |
| VCU | 3000 | `duty` | `uint32` |
| VCU | 3001 | `state` | `enum` |
| VCU | 3002 | `speed` | `float32` |
| VCU | 3003 | `high_pressure` | `float32` |
| VCU | 3004 | `low_pressure` | `float32` |
| VCU | 3005 | `brakes_enabled` | `bool` |
| VCU | 3006 | `packet_counter` | `uint32` |
| VCU | 3007 | `uptime_ms` | `uint64` |
| LCU | 3008 | `levitation_height` | `float32` |
| LCU | 3009 | `target_height` | `float32` |
| LCU | 3010 | `coil_current` | `float32` |
| LCU | 3011 | `coil_temperature` | `float32` |
| LCU | 3012 | `controller_enabled` | `bool` |
| LCU | 3013 | `controller_state` | `enum` |
| LCU | 3014 | `cycle_count` | `uint32` |
| LCU | 3015 | `control_error` | `float64` |
| PCU | 3016 | `bus_voltage` | `float32` |
| PCU | 3017 | `bus_current` | `float32` |
| PCU | 3018 | `power` | `float64` |
| PCU | 3019 | `state_of_charge` | `uint8` |
| PCU | 3020 | `contactor_closed` | `bool` |
| PCU | 3021 | `precharge_complete` | `bool` |
| PCU | 3022 | `energy_wh` | `uint64` |
| PCU | 3023 | `fault_code` | `uint16` |
| HVBMS | 3024 | `pack_voltage` | `float32` |
| HVBMS | 3025 | `pack_current` | `float32` |
| HVBMS | 3026 | `cell_voltage_min` | `float32` |
| HVBMS | 3027 | `cell_voltage_max` | `float32` |
| HVBMS | 3028 | `temperature_min` | `int16` |
| HVBMS | 3029 | `temperature_max` | `int16` |
| HVBMS | 3030 | `balancing_enabled` | `bool` |
| HVBMS | 3031 | `bms_state` | `enum` |

## Order Parameters

The v3 validator forbids sharing a measurement between telemetry and orders.
Each parameter therefore has a separate alias ending in `_command` and its own
numeric ID. Packet IDs, parameter wire types and parameter order remain identical
to the sender. These four definitions do not create extra telemetry CSV files.

| Board | Order ID | Parameter ID | ADJv2 variable | ADJv3 variable | Wire type |
| --- | --- | --- | --- | --- | --- |
| VCU | 1002 | 3032 | `duty` | `duty_command` | `uint32` |
| LCU | 1103 | 3033 | `target_height` | `target_height_command` | `float32` |
| PCU | 1203 | 3034 | `contactor_closed` | `contactor_closed_command` | `bool` |
| HVBMS | 1303 | 3035 | `balancing_enabled` | `balancing_enabled_command` | `bool` |

## Network and Load

The backend UDP endpoint is `127.0.0.9:50400`. Each board uses its own
loopback IP and TCP server port `50500`. The declared `1ms`, `10ms` and
`100ms` periods give a nominal 2640 UDP packets/s and 7520 measurement
rows/s when everything is selected. Actual sending rate depends on Chimera.

The VCU Brake order `1001` has no parameters. Duty order `1002` retains
a single `uint32` parameter, matching the sender fixture.

## Message IDs

The ADJv3 validator requires the four severities and restricts their IDs
to `3..511`. The legacy sender fixture has `info=1`, `fault=2` and no
`panic`. This v3 fixture follows the standard v3 severity IDs:

| Severity | Sender ADJv2 | This ADJv3 |
| --- | --- | --- |
| info | 1 | 12 |
| fault | 2 | 10 |
| warning | 3 | 11 |
| panic | Not defined | 13 |

This difference does not change UDP telemetry or order payloads. Align the
sender severity IDs separately before testing free-text TCP messages.
The sender branch is left unchanged by this conversion.

## Validation

The validator and schemas are imported from `origin/adjv3-software` at
`a59fac9e`. Only trailing whitespace in the Python scripts is normalized;
validation logic and schemas are unchanged.

```sh
python3 .github/workflows/scripts/adj-tester/main.py --no-color
```

Verify both schema validity and packet equivalence against the sender
fixture before running load tests. Numeric measurement IDs are not
individually transmitted in UDP data payloads.

## Protection Test Cases

Twelve protection definitions are shared by the `test-logging-adjv3` and
`test-logging-chimera` fixtures. They cover all five protection kinds, both
severities, numeric/enum/boolean values, two protections on one measurement,
and optional accumulation durations. Thresholds use the raw measurement values
(pod units); these are synthetic test settings, not operating limits.

| Board | Measurement alias / v2 ID | Position | Kind | Threshold(s) | Severity | Duration |
| --- | --- | --- | --- | --- | --- | --- |
| VCU | `duty` | 1 | Above | 90 | Warning | 0 |
| VCU | `state` | 1 | Equal | 3 | Fault | 0 |
| VCU | `speed` | 1 | Above | 30 | Warning | 0 |
| VCU | `speed` | 2 | Above | 40 | Fault | 250ms |
| LCU | `levitation_height` | 1 | Range | 5, 25 | Fault | 0 |
| LCU | `controller_enabled` | 1 | NotEqual | 1 | Warning | 0 |
| LCU | `coil_temperature` | 1 | Above | 80 | Fault | 500ms |
| PCU | `bus_voltage` | 1 | Below | 300 | Fault | 0 |
| PCU | `fault_code` | 1 | NotEqual | 0 | Fault | 0 |
| PCU | `power` | 1 | Range | -5000, 100000 | Warning | 1s |
| HVBMS | `temperature_max` | 1 | Above | 60 | Fault | 0 |
| HVBMS | `cell_voltage_min` | 1 | Below | 3 | Fault | 0 |

`Equal` on `state` uses enum index 3 (`Fault`); `NotEqual` on
`controller_enabled` uses 1 (`true`). An omitted duration is zero. The
configured duration is protection metadata, not the notification timestamp.

ADJv3 resolves each protection packet ID as `(position << 13) | measurement_id`,
where positions start at 1 and follow the array order. The v3 loader synthesizes
these packets; they must not be added to the UDP data packet definitions.
ADJv2 retains its existing string measurement IDs and uses the same protection
arrays as metadata; it does not gain v3 numeric measurement IDs.

The v3 fixture also declares `protectionTypes` in `general_info.json`. The v2
general-info schema does not allow that property, so it remains absent there.
The v2 validator accepts extra measurement fields but does not validate
protection semantics. Matching metadata does not establish TCP wire
compatibility or make Chimera emit protection frames automatically: the sender
must support the receiver's compound IDs and frame format. The existing message
severity ID differences are unchanged by this protection-only change.
