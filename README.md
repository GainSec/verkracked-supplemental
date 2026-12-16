# Custom tools and lab inputs: whitepaper, first release

This folder holds the custom scripts, test programs and synthetic lab inputs that the verification steps of the first release of *Examining the security posture of another Anti-Crime Ecosystem* (version 0.1) call. Finding numbers below are the first release's.

Nothing here is Verkada, Telit, Quectel or Silicon Labs software. No firmware, device binaries, application packages, recovered filesystems, keys, credentials or captures are included. Every identifier and token in the inputs is a synthetic lab value. The only real hostnames are the three Verkada service names in the certificate that the Finding 26 test server generates for itself and serves on loopback.

Paths inside each device folder match the relative paths printed in the paper's commands. Run the commands from that device folder.

## GC31-E Outdoor Cellular Gateway (Telit LN920 modem)

| File | Used by | What it is |
|---|---|---|
| `tools/ln920_logical_dump.py` | Finding 12 (GC31-10) | Resumable, read-only acquisition of the modem's files from a JSONL manifest of paths and sizes. Calls the acquirer below once per file and checks each file's size and SHA-256. |
| `tools/ln920_atfs_acquire.py` | Finding 12 (GC31-10) | Reads one file through the modem's AT filesystem service (`AT#M2MREAD`) with binary-safe framing, then restores the service's working directory. Needs `pyserial`. |
| `tests/test_ln920_atfs_acquire.py` | — | Unit tests for the acquirer, using a fake serial port. Run `python3 -m unittest tests.test_ln920_atfs_acquire` from this folder. |

The manifest is not included; it lists one modem's own files. The `--extended` option of `ln920_logical_dump.py` is not used by the paper.

## BH61 Wireless Alarm Hub

| File | Used by | What it is |
|---|---|---|
| `go-x509-pretrust/BH61-GO-X509-PRETRUST-PANIC-SERVER.go` | Finding 26 (BH61-027) | Loopback-only TLS server (127.0.0.1:18444) that sends a certificate chain with a second same-subject parent using an unknown or DSA public key (`-mode unknown` or `-mode dsa`). Built as `server-current` in the paper. |
| `go-x509-pretrust/BH61-GO-X509-PRETRUST-CONTROL-CLIENT.go` | Finding 26 (BH61-027) | Minimal Go TLS client used as the control. Built as `client-current` in the paper. |
| `go-x509-pretrust/BH61-GO-X509-SERVER-OVERRIDE.json` | Finding 26 (BH61-027) | Server-override file pointing the hub's services at the loopback server. |
| `test-fixtures/auth-redirect/` | Finding 27 (BH61-009) | Inert configuration (serial number, device ID, security token, server override) and the two HTTP responses served by `socat`: a 302 redirect to a second loopback origin, and a 200. |
| `evidence/q12-factory-http-exact-userland/*.request.json` | Finding 28 (merge-M05) | Request bodies sent to the factory service: three `run_test` names and the `set_conf` body whose serial-number field carries the syslog-ng configuration injection. |
| `evidence/q12-factory-http-exact-userland/config/` | Finding 28 (merge-M05) | Synthetic `dev`, `hardware_revision`, `mac_address` and `serial_number` values installed into the lab root. |
| `evidence/q49-version-manager-sensor-path/*.inert` | Finding 29 (BH61-017) | The two boot-counter values. Each holds a command substitution inside an array subscript; the startup script's arithmetic runs it, which creates a marker file. |
| `derived/q35-cve-2022-0778/BH61-SYSLOG-NG-CVE-2022-0778.conf` | Finding 37 (merge-M20) | Offline syslog-ng configuration that sends local log lines to an HTTPS destination on 127.0.0.1:12345. |
| `derived/q35-cve-2022-0778/BH61-SYSLOG-NG-CVE-2022-0778.input.log` | Finding 37 (merge-M20) | Four synthetic log lines used as input. |

Build the two Go programs with `go build -o server-current BH61-GO-X509-PRETRUST-PANIC-SERVER.go` and `go build -o client-current BH61-GO-X509-PRETRUST-CONTROL-CLIENT.go`.

For Finding 37, the paper's command also copies the hub's own `syslog-ng`, `syslog-ng-ctl` and a `persist` state file into the same folder. Those come from the hub's firmware and are not included.

## SHA-256

```
470f8b4a6897009c426f3aa5670f6f44d89e149918d8a27eb76eeb3fe7d500d0  gc31-e-outdoor-gateway/tools/ln920_atfs_acquire.py
6e83cce03b3fdf6469163a161be6317b36a8f2d4e6628ae0f7c8264ad52aa909  gc31-e-outdoor-gateway/tools/ln920_logical_dump.py
31da20f3d4b4368be453aec087fb37efdb1906863ea64fc079d7ed454248c459  gc31-e-outdoor-gateway/tests/test_ln920_atfs_acquire.py
50c51fd51a339177e48eb7182eb20a436bb95ab0a6833dcfb929f8eee787bc60  bh61-wireless-alarm-hub/go-x509-pretrust/BH61-GO-X509-PRETRUST-PANIC-SERVER.go
3d0cd5dc7c9e8fe5b9cda8756fbf4839a0248c9eceba5df7dd8d86b8b0cd516f  bh61-wireless-alarm-hub/go-x509-pretrust/BH61-GO-X509-PRETRUST-CONTROL-CLIENT.go
05bad70c2c639ec372c840f534d7a12888a857da211ae0aac12ab501c468e33e  bh61-wireless-alarm-hub/go-x509-pretrust/BH61-GO-X509-SERVER-OVERRIDE.json
785b6241b6142bd5a91cf840c855b09fcdcd1c529330be7e2fbaa01a64276d53  bh61-wireless-alarm-hub/test-fixtures/auth-redirect/config/device_id
e03624b4fa7d71a77525af19ee923dcc146535cc3b891cfef482a2b2d91238d1  bh61-wireless-alarm-hub/test-fixtures/auth-redirect/config/security_token
a9d1e941df2f71ca78a4c43c42a1d99795ad83e3852909d0bda9cc80ca94302c  bh61-wireless-alarm-hub/test-fixtures/auth-redirect/config/serial_number
1364ca488d85bd2aa9e10d2cb7ca382f1502057e46016d271d435279607e3e45  bh61-wireless-alarm-hub/test-fixtures/auth-redirect/config/server_override.json
44ad2a18185d8a6504b531521ce4a9608a2ab2941568aaaf03111df87ffee6b9  bh61-wireless-alarm-hub/test-fixtures/auth-redirect/response-ok.http
9b00eee1090e42ee934e4fbb11ed8025ef95ab0fb554e26300c446ba7c4703a0  bh61-wireless-alarm-hub/test-fixtures/auth-redirect/response-redirect.http
2d0ec327b0660e3cc8decc30a369a9852ab5647b436cdde7a27034cf68f14cff  bh61-wireless-alarm-hub/evidence/q12-factory-http-exact-userland/run-test-id.request.json
3cd6803959677d9f43ec4b96acaef48e456f4a71543582f3612fe14674eb3617  bh61-wireless-alarm-hub/evidence/q12-factory-http-exact-userland/run-test-missing.request.json
074ed45343da357482cf169db792d0c08c6ace35b3a76640953809e096620cdd  bh61-wireless-alarm-hub/evidence/q12-factory-http-exact-userland/run-test-traversal.request.json
8b488a4924d9b47ffcf430c1c7fed29bbb42b6c48f9cdba7230345541576c27b  bh61-wireless-alarm-hub/evidence/q12-factory-http-exact-userland/set-conf-f04.request.json
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  bh61-wireless-alarm-hub/evidence/q12-factory-http-exact-userland/config/dev
82e26e2fa9e596a7323d2396de88c9ba2baa920ca770bb1f15f58fb71c87837b  bh61-wireless-alarm-hub/evidence/q12-factory-http-exact-userland/config/hardware_revision
c27c02f297b7a634b7b2c5c214e807c983bf64855e84e49620441b9f37d4df3d  bh61-wireless-alarm-hub/evidence/q12-factory-http-exact-userland/config/mac_address
60688463e38dd0c0d4e693a6d6fb304678ec883313ca6233b4932c131100b14b  bh61-wireless-alarm-hub/evidence/q12-factory-http-exact-userland/config/serial_number
7cd3ae95335b5b72380b00f62126ef98163860bc3f9edf49741579cee6f27fdb  bh61-wireless-alarm-hub/evidence/q49-version-manager-sensor-path/boot_count.inert
1798a8db0d9f3eb4e903c55dea355b635d55c559a8081a036236b4e732d4cbf6  bh61-wireless-alarm-hub/evidence/q49-version-manager-sensor-path/version_boot_count.inert
dc6bf56ce4111094e1604dc12b9095a4fc9d8b15a1ec4557ca18aab56a5142ca  bh61-wireless-alarm-hub/derived/q35-cve-2022-0778/BH61-SYSLOG-NG-CVE-2022-0778.conf
de591a408ca87de65fac7eb5ee97063863c5da203f18137ac83cb3c0534fe089  bh61-wireless-alarm-hub/derived/q35-cve-2022-0778/BH61-SYSLOG-NG-CVE-2022-0778.input.log
```

## Public tools used by the steps

These are other people's projects and are not copied here.

- Qualcomm EDL client: https://github.com/bkerler/edl
- QCSuper (LTE module diagnostic and EFS access): https://github.com/P1sec/QCSuper
- radare2: https://github.com/radareorg/radare2
- redress: https://github.com/goretk/redress
- GoReSym: https://github.com/mandiant/GoReSym
- govulncheck: https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck
- CVE-2022-0778 test server and certificates (Finding 37), commit 7b5f33a6b388386ef2a199b7ab0ef395935d430b: https://github.com/yywing/cve-2022-0778
- socket.io-parser 3.3.2, 3.3.3 and 3.3.6 sources (Finding 37): https://github.com/socketio/socket.io-parser

The alarm hub's sub-GHz framework and local framework have their own repositories:

- https://github.com/GainSec/verkada-verkracked-subghz-framework
- https://github.com/GainSec/verkada-verkracked-alarm-hub-local-framework
