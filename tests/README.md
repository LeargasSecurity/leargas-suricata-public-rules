# Tests

`make_modbus_test_pcap.py` builds a dependency-free pcap (no scapy) containing a
full TCP handshake and malicious Modbus requests that exercise the Modbus rules:

- an oversized MBAP length (declared 320 > 254) — CVE-2017-16740 primitive,
- an FC03 read with quantity 300 (> 125) — CVE-2021-22659,
- an isolated well-formed flow so the quantity path is exercised cleanly.

```bash
python3 tests/make_modbus_test_pcap.py /tmp/modbus-test.pcap
suricata -r /tmp/modbus-test.pcap -S ../rules/modbus.rules -l /tmp
cat /tmp/fast.log
```

Expected: alerts for `42000502` (oversized length) and `42122659` (FC03 quantity).
