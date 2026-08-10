# Changelog

All notable changes to this project are documented here.

## [Unreleased]

### Added
- Initial public release.
- `rules/modbus.rules` — Modbus/TCP: oversized MBAP length anomaly and repeated-send
  DoS (CVE-2017-16740, behavioral), and out-of-spec read/write register quantity
  (CVE-2021-22659). SIDs 42000502, 42016740, 42122659–42122662.
- `rules/dnp3.rules` — DNP3: `len_too_small` / `flooded` / `bad_link_crc` anomalies
  and control-plane functions (Operate/Direct-Operate → T0855, Cold/Warm Restart →
  T0816). SIDs 42020001–42020013.
- `rules/enip.rules` — EtherNet/IP + CIP for Rockwell/Allen-Bradley, motivated by
  CISA AA26-097A (CyberAv3ngers / IRGC-CEC): List Identity/Services/Interfaces
  recon (T0846), external RegisterSession (T0886), and CIP Write Tag /
  Set_Attribute_Single (T0836) / Forward_Open (T0886) from `$EXTERNAL_NET`.
  SIDs 42044001–42044012. Requires enabling Suricata's `enip` parser.
- `tests/make_modbus_test_pcap.py` — dependency-free pcap generator for firing tests.
- GitHub Actions `suricata -T` load-test CI.
- GPL-2.0 license, README with SID allocation table, contribution guide.
