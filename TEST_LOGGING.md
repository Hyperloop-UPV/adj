# Logging Test ADJ (v2)

ADJv2 configuration for Chimera logging tests with four boards, 32 measurements,
12 UDP data packets and five orders. It retains the original
`test-tcp-chimera` VCU, `duty: uint32` and orders `1001`/`1002`.

Only `test-logging` is updated here. The `test-tcp-chimera` and ADJv3 branches
must be synchronized separately before running equivalent sender/receiver tests.

## Topology

All addresses are local loopback addresses. The backend listens on
`127.0.0.9:50400` for UDP. Each board uses its own IP and TCP server port `50500`.

| Board | Board ID | IP | Measurements | Data packets | Orders |
| --- | --- | --- | --- | --- | --- |
| VCU | 11 | 127.0.0.3 | 8 | 3 | 2 |
| LCU | 12 | 127.0.0.4 | 8 | 3 | 1 |
| PCU | 13 | 127.0.0.5 | 8 | 3 | 1 |
| HVBMS | 14 | 127.0.0.6 | 8 | 3 | 1 |

## Measurements

Numeric, boolean and enum measurements exercise different CSV values and
wire widths. Units are explicitly defined in `general_info.json`. The
reference `Percentage` conversion (`/100`) is retained.

### VCU

| Measurement ID / ADJv3 alias | Type | Unit or enum variants |
| --- | --- | --- |
| `duty` | `uint32` | Percentage |
| `state` | `enum` | Idle, Ready, Running, Fault |
| `speed` | `float32` | m/s |
| `high_pressure` | `float32` | bar |
| `low_pressure` | `float32` | bar |
| `brakes_enabled` | `bool` | — |
| `packet_counter` | `uint32` | count |
| `uptime_ms` | `uint64` | ms |

### LCU

| Measurement ID / ADJv3 alias | Type | Unit or enum variants |
| --- | --- | --- |
| `levitation_height` | `float32` | mm |
| `target_height` | `float32` | mm |
| `coil_current` | `float32` | A |
| `coil_temperature` | `float32` | ºC |
| `controller_enabled` | `bool` | — |
| `controller_state` | `enum` | Disabled, Starting, Levitating, Fault |
| `cycle_count` | `uint32` | count |
| `control_error` | `float64` | mm |

### PCU

| Measurement ID / ADJv3 alias | Type | Unit or enum variants |
| --- | --- | --- |
| `bus_voltage` | `float32` | V |
| `bus_current` | `float32` | A |
| `power` | `float64` | W |
| `state_of_charge` | `uint8` | Percentage |
| `contactor_closed` | `bool` | — |
| `precharge_complete` | `bool` | — |
| `energy_wh` | `uint64` | Wh |
| `fault_code` | `uint16` | count |

### HVBMS

| Measurement ID / ADJv3 alias | Type | Unit or enum variants |
| --- | --- | --- |
| `pack_voltage` | `float32` | V |
| `pack_current` | `float32` | A |
| `cell_voltage_min` | `float32` | V |
| `cell_voltage_max` | `float32` | V |
| `temperature_min` | `int16` | ºC |
| `temperature_max` | `int16` | ºC |
| `balancing_enabled` | `bool` | — |
| `bms_state` | `enum` | Idle, Charging, Discharging, Fault |

## Packets

| Board | Packet ID | Type | Period | Variables, in wire order |
| --- | --- | --- | --- | --- |
| VCU | 1000 | data | 10ms | `duty` |
| VCU | 1003 | data | 10ms | `speed`, `high_pressure`, `low_pressure` |
| VCU | 1004 | data | 100ms | `state`, `brakes_enabled`, `packet_counter`, `uptime_ms` |
| VCU | 1001 | order | On request | None |
| VCU | 1002 | order | On request | `duty` |
| LCU | 1100 | data | 1ms | `levitation_height`, `target_height`, `control_error` |
| LCU | 1101 | data | 10ms | `coil_current`, `coil_temperature` |
| LCU | 1102 | data | 100ms | `controller_enabled`, `controller_state`, `cycle_count` |
| LCU | 1103 | order | On request | `target_height` |
| PCU | 1200 | data | 1ms | `bus_voltage`, `bus_current`, `power` |
| PCU | 1201 | data | 10ms | `state_of_charge`, `energy_wh` |
| PCU | 1202 | data | 100ms | `contactor_closed`, `precharge_complete`, `fault_code` |
| PCU | 1203 | order | On request | `contactor_closed` |
| HVBMS | 1300 | data | 10ms | `pack_voltage`, `pack_current`, `cell_voltage_min`, `cell_voltage_max` |
| HVBMS | 1301 | data | 10ms | `temperature_min`, `temperature_max` |
| HVBMS | 1302 | data | 100ms | `balancing_enabled`, `bms_state` |
| HVBMS | 1303 | order | On request | `balancing_enabled` |

## Load Profile

Following the declared periods gives a nominal **2640 UDP packets/s** and
**7520 measurement rows/s** when every measurement is selected. These are
configuration-derived rates, not measured throughput. Chimera settings can
override the actual sending rate.

The baseline mixes `1ms`, `10ms` and `100ms` periods. Increase load in
controlled steps and compare received packets, written rows, channel occupancy,
CPU, memory and final drain time. With all measurements selected, logging
creates 32 measurement CSVs grouped under four board directories.

## ADJv3 Counterpart

Keep the same packet IDs, field order, wire types, enum option order and
network addresses. Each ADJv2 measurement string ID corresponds to the ADJv3
`alias`; ADJv3 also needs its own numeric measurement IDs. Those numeric
measurement IDs are not individually transmitted in a data packet.

Orders `1001` (Brake, no parameters) and `1002` (Duty, one `uint32`) retain
the reference contract. The existing `test-tcp-chimera-v3` order `1002`
uses `float32`; align it explicitly before testing those orders.

## Validation

Use the repository's existing ADJv2 validator without changing its rules:

```sh
python3 .github/workflows/scripts/adj-tester/main.py --no-color
```

Every measurement is used in telemetry, all packet IDs are globally unique,
and all measurement, packet, socket and unit references are explicit.
