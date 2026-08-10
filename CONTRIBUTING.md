# Contributing to Léargas Suricata Public Rules

Thanks for helping improve Léargas's open ICS/OT Suricata rules. This project is
maintained by **Léargas Security** and released under **GPL-2.0**.

## Ground rules

- By contributing, you agree your work is licensed under **GPL-2.0**.
- Keep it public-safe: **no** customer names, internal IPs/hostnames, or private
  infrastructure in rules, comments, or test data. Use `$HOME_NET` / `$EXTERNAL_NET`.

## Rule requirements

- Every rule file must pass `suricata -T -S rules/<file>.rules` (CI enforces this).
- Prefer Suricata's **built-in** parsers (`modbus`, `dnp3`, `enip`) and their
  `app-layer-event` / keyword surface over brittle fixed byte offsets.
- Favour **structural / behavioral** detection over exact exploit bytes, especially
  where no public PoC exists; label CVE-attributed behavioral rules as "possible".
- Add an ATT&CK-ICS `metadata:` reference where applicable, and set `target:`.

## SID ranges

| Range | Protocol |
|---|---|
| `42000000`–`42099999` | Modbus |
| `42020000`–`42029999` | DNP3 |
| `42044000`–`42044999` | EtherNet/IP + CIP |
| `3700000`–`3700999` | S7comm (reserved — `suricata-ics-parsers`) |

Pick the next free SID in the relevant range and never reuse one.

## Testing your change

```bash
for f in rules/*.rules; do suricata -T -S "$f"; done
# optional: prove firing with a crafted pcap
python3 tests/make_modbus_test_pcap.py /tmp/t.pcap
suricata -r /tmp/t.pcap -S rules/modbus.rules -l /tmp && grep alert /tmp/fast.log
```

Open a pull request with a clear description and any relevant references.
