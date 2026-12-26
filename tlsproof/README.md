# TLS proof

A test app that shows, on a real phone, whether the platform's own TLS 1.3 signs a
handshake with an Android Keystore key and gives the exporter (RFC 8446, section
7.5) that the link between two devices needs. It writes what it saw to one result
file. `docs/plans/706.md` says which decisions wait for that file.

The app is installed beside xKey and shares no code, key or data with it. It is a
module of its own, `:tlsproof`. It is **never released**: the release tasks do not
build it and `:app` does not depend on it.

## Install and start

Android 12 (API 31) or later, the first with a public exporter call.

```
make tlsproof
adb install tlsproof/build/outputs/apk/debug/tlsproof-debug.apk
```

Unlock the phone and keep the app's screen open until it says `done`.

| Part | What it does | Start |
| --- | --- | --- |
| A | Both ends in this one phone: every kind of Keystore key, both certificate forms, both roles, resumption, ML-DSA keys | The first button, or the command below |
| B | The phone against the `openssl` of a computer, over the cable, in both roles | `tlsproof/peer/run-tcp.sh` |
| C | Two phones over Bluetooth, one GATT connection for each run | On one phone the server button, then on the other the client button |

```
adb shell am start -n com.automatethethings.xkey.tlsproof/.MainActivity --es part a --ei repeats 20
```

`repeats` is how often each setting runs: 20 in part A, 5 in part B and 10 for
each MTU in part C when it is not given. The value used is in the file.

Part B needs `adb`, one connected phone (or `ANDROID_SERIAL`) and OpenSSL 3.5 or
later. The script takes `server`, `client` or `both` (the phone's role) and the
repeats, and at the end copies the result file to the current directory.
`run-tcp.sh --self-test` tries the script's own two ends without a phone. OpenSSL
prints exporter values without a context only, so with a context part B compares
nothing.

Part C asks for the Bluetooth permissions. Start it only where no stranger runs
this app: the client takes any phone that advertises it. Nothing but test lines goes
over the connection.

## The result file

`/sdcard/Android/data/com.automatethethings.xkey.tlsproof/files/tlsproof-<model>-api<level>.jsonl`

```
adb pull /sdcard/Android/data/com.automatethethings.xkey.tlsproof/files/
```

One JSON object for each line. Every start of a part adds lines to the same file.
`status.txt` beside it holds the state of the newest start and is no result.

| `record` | What the line is |
| --- | --- |
| `start` | The phone, its Android, its TLS provider and the repeats |
| `key` | One Keystore key: what was asked, where it is kept, its attestation, and signatures made with it outside TLS |
| `certificate` | A certificate that could not be made |
| `run` | One TLS connection |
| `ml_dsa` | One attempt to make and use an ML-DSA key; ML-DSA is not used in TLS here |
| `stopped` | A setting that hung twice in a row, and how many of its runs were left out |
| `end` | How many runs worked and failed. **A start without an end was cut off.** |

A failed run is a line like any other, with `result` `failed` and the error text.
`not read` means the app could not read the value: it is neither false nor zero.
`not applicable` means there is no such value in that run. Exporter values are
secret, so the file says only whether they exist and are equal. Bluetooth
addresses, account names and serial numbers are taken out of every text.

### Fields of a run

| Field | Meaning |
| --- | --- |
| `session`, `part`, `repeat` | The start this run belongs to, its part, and which repeat it is, from 0 |
| `cold` | The first run of its setting, which is slower |
| `result`, `error` | `ok` or `failed`, and the error with its causes |
| `peer_error` | The error at the other end, where this app can see it |
| `transport`, `peer`, `api` | What carried the bytes, who the other end was, and the interface used for TLS at this end |
| `role` | This end's TLS role |
| `protocol`, `cipher_suite` | As the platform gives them |
| `group_server_hello` | The key exchange group, read from the ServerHello bytes |
| `group_peer` | The same as the other end names it. Always `not read` in part A: Android has no public interface for it |
| `hello_retry` | Whether the server asked for another group first |
| `key_curve`, `key_digests`, `key_purposes`, `key_challenge` | How the key was made |
| `key_asked_location`, `key_location` | Where the key was asked to be, and where the Keystore says it is |
| `certificate_form`, `certificate_count`, `certificate_bytes` | What this end sent as its certificate |
| `connect_to_finished_ms` | From the first handshake step to its end, at this end |
| `bytes_out`, `bytes_in` | TLS bytes of the handshake |
| `flights_out`, `flights_in` | The same, split where the direction changed |
| `mtu`, `mtu_granted` | The Bluetooth MTU the messages were cut for, and the one the system granted. In part A no radio is used and the MTU is only a number to count with |
| `messages_out`, `messages_in` | How many Bluetooth messages the bytes take at that MTU |
| `first_server_flight_bytes`, `first_server_flight_messages` | The server's answer with its certificate, and its messages at each MTU. `not read` for a client over TCP, which brings it in pieces of its own |
| `resumed`, `resumption_case` | Whether the ServerHello resumed an earlier session, and how the run was set up for it |
| `engine_supported` | What the platform says about exporters for this TLS engine |
| `exporter_before_handshake` | What the exporter gave before the handshake |
| `exporters` | For each label and context: whether each end has a value, whether both are equal, and the error if reading failed |
| `exporter_differs_from_first` | Whether the values differ from the first run of the setting. They must |

## Remove

The app deletes its keys when a part ends. Uninstalling it deletes the result file
too, so copy the file first.

```
adb uninstall com.automatethethings.xkey.tlsproof
```
