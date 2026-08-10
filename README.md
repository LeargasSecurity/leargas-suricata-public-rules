# Léargas Suricata Public Rules

Open-source [Suricata](https://suricata.io/) detection rules for **Industrial
Control System (ICS/OT)** protocols, maintained by **Léargas Security**.

These rules target Suricata's **built-in** application-layer parsers (Modbus,
DNP3, ENIP/CIP) — no plugin required. They favour **structural / behavioral**
detection (protocol anomalies, out-of-spec values, control-plane operations) over
fixed exploit-byte signatures, and are mapped to
[MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/) where applicable.

> For **S7comm / S7comm-plus**, which Suricata does **not** parse natively, see the
> separate Rust parser plugin: **[suricata-ics-parsers](https://github.com/LeargasSecurity/suricata-ics-parsers)**.

## Contents

| File | Protocol | Parser | Highlights |
|---|---|---|---|
| [`rules/modbus.rules`](rules/modbus.rules) | Modbus/TCP | built-in `modbus` | Oversized MBAP length (CVE-2017-16740), repeated-send DoS, out-of-spec read/write quantity (CVE-2021-22659) |
| [`rules/dnp3.rules`](rules/dnp3.rules) | DNP3 | built-in `dnp3` | `len_too_small` / `flooded` / `bad_link_crc` anomalies; Operate / Direct-Operate; Cold / Warm Restart |
| [`rules/enip.rules`](rules/enip.rules) | EtherNet/IP + CIP | built-in `enip` | Rockwell/Allen-Bradley (CISA AA26-097A): List Identity/Services/Interfaces recon, external RegisterSession, CIP Write Tag / Set_Attribute_Single / Forward_Open from external |

## SID allocation

Rules use a private SID range to avoid collisions with ET/registered rules:

| Range | Protocol | Notes |
|---|---|---|
| `42000502`, `42016740`, `42122659`–`42122662` | Modbus | anomaly + CVE-2017-16740 / CVE-2021-22659 |
| `42020001`–`42020013` | DNP3 | anomalies + control functions |
| `42044000`–`42044999` | EtherNet/IP + CIP | AA26-097A recon + external session/CIP writes (`42044001`–`42044012`) |
| `3700000`–`3700999` | S7comm | **reserved** — lives in `suricata-ics-parsers` |

## Usage

Suricata's Modbus and DNP3 parsers are enabled by default. The **EtherNet/IP
parser is disabled by default** — enable it before using `rules/enip.rules`:

```yaml
# suricata.yaml
app-layer:
  protocols:
    enip:
      enabled: yes
      detection-ports:
        dp: 44818
rule-files:
  - /path/to/leargas-suricata-public-rules/rules/modbus.rules
  - /path/to/leargas-suricata-public-rules/rules/dnp3.rules
  - /path/to/leargas-suricata-public-rules/rules/enip.rules
```

Validate a rule file without running live:

```bash
suricata -T -S rules/modbus.rules
suricata -T -S rules/dnp3.rules
```

Set `$HOME_NET` to your OT ranges. All thresholds (e.g. the CVE-2017-16740
`detection_filter` counts) are tunable inline.

## Testing

[`tests/make_modbus_test_pcap.py`](tests/make_modbus_test_pcap.py) builds a
dependency-free pcap (full TCP handshake + malicious Modbus requests) to confirm
the rules **fire**, not just load:

```bash
python3 tests/make_modbus_test_pcap.py /tmp/modbus-test.pcap
suricata -r /tmp/modbus-test.pcap -S rules/modbus.rules -l /tmp
grep -c alert /tmp/fast.log
```

CI (`.github/workflows/lint.yml`) load-tests every rule file with `suricata -T`.

## Companion detections

Several of these have a **Zeek** companion (behavioral, notice-based) maintained
separately in Léargas's private Zeek detection package. The Suricata rule and the
Zeek script are complementary — Suricata's per-packet inspection catches declared
anomalies independent of parser state; Zeek's stateful parser carries full session
context.

## Notes on scope

- **Modbus** — the 2-byte MBAP length allows a true "oversized" test (`byte_test > 254`).
- **DNP3** — the 1-byte link-layer length **cannot** oversize; the malformed case is
  the parser's `dnp3.len_too_small` event, which these rules use.
- No public PoC exists for CVE-2017-16740; the CVE-attributed rules are behavioral
  (oversized + repeated-send) and labelled "possible" accordingly.
- **EtherNet/IP (AA26-097A)** — the CISA campaign uses **no CVEs**; it abuses
  internet exposure and legitimate engineering software (Studio 5000). These
  rules catch recon/fingerprinting, internet-sourced sessions, and CIP
  write/config services from `$EXTERNAL_NET`. They **cannot** detect that a PLC
  is internet-exposed — that is an attack-surface/ASM problem, not IDS. Scope is
  `$EXTERNAL_NET -> $HOME_NET 44818`; swap to `any` to also surface internal
  engineering writes (higher volume).

## License

Licensed under **GPL-2.0** (see [LICENSE](LICENSE)), matching the Suricata
ecosystem. Detection rules are data, not a derivative of Suricata's code; the
license is chosen for ecosystem consistency.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). New rules must load under `suricata -T`,
use the documented SID ranges, and carry an ATT&CK-ICS reference where applicable.
