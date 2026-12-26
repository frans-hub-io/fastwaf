# Fuzz gate (1 h smoke per MQTT target)

`crates/fastwaf-mqtt/fuzz` at `987b2c0` (targets unchanged since `c071151`), built with `cargo +nightly fuzz build`
(release, debug assertions, AddressSanitizer), run sequentially on the laptop as one background job next to the kind
gates. Flags as in contract section 6: `-rss_limit_mb=256 -malloc_limit_mb=64 -timeout=1 -max_total_time=3600`.
Seed corpus: the track A corpus of the 10-minute runs. Started 2026-12-20T00:48:47Z.

| Check | Measured | Threshold | Result |
|---|---|---|---|
| decode_stream: 1 h without crash, timeout or OOM | 3 601 s, 141 566 393 runs (39 313/s), cov 1 294, ft 4 953, corpus 773, peak RSS 179 MB, slowest unit 0 s | 1 h, no crash, no timeout, no OOM | PASS |
| session (first run): stopped by a 1 s timeout after 1 816 s | 23 618 979 runs; the input (54 bytes, below) runs in 3-4 ms when replayed | no timeout | FAIL (environmental, see notes) |
| session (rerun): 1 h without crash, timeout or OOM | 3 601 s, 53 842 095 runs (14 951/s), cov 2 346, ft 8 992, corpus 1 005, peak RSS 147 MB, slowest unit 0 s | 1 h, no crash, no timeout, no OOM | PASS |
| roundtrip: 1 h without crash, timeout or OOM | 3 601 s, 646 758 399 runs (179 605/s), cov 1 838, ft 3 619, corpus 538, peak RSS 151 MB, slowest unit 0 s | 1 h, no crash, no timeout, no OOM | PASS |

## Notes

- The first `session` run hit libFuzzer's 1 s timeout at 02:19:05Z. At that moment a parallel `cargo test` build had
  three linkers of about 2.5 GB each running, the Docker VM was down to about 1 GB of available memory, and the node
  OOM killer ended a kind bench pod in the same second. Replaying the saved input with the same flags took 3 to 4 ms in
  three runs, so the timeout was a stall of the machine, not a hang in the session code. The target was run again for
  a full hour on a quiet machine, without a finding.
- The timeout input, for the record (hex): `01 08 21 02 ff 51 07 24 73 68 61 72 24 73 01 8f 00 19 82 17 40 60 00 03 61
  2f 23 01 00 03 61 2f 23 00 00 06 04 09 02 03 11 07 00 32 00 27 3f 4d 51 54 00 65 2f 51`.
- Before a release the contract asks for 24 h per target (lab or the scheduled `fuzz.yml`).
