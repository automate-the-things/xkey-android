# USB live run

> **Status: REFERENCE** · Scope: procedure and results of the USB live run · Last verified: 2026-12-24

This page holds the procedure and the results of a live run of the desktop
conformance probe over the USB accessory (AOA) transport, on a dedicated test
phone, never a personal phone.

The run is planned: see the `usb-live-run` row of [docs/SPEC.md](../SPEC.md).
It needs the USB mode of the probe, which is
[go-xkey issue 122](https://github.com/automate-the-things/go-xkey/issues/122).
The phone side is in place, with the `make` targets that set up the phone (the
`usb-host-probe` row).

The run drives the desktop conformance probe, `cmd/e2eprobe` in the go-xkey
repository, over [the USB accessory transport](architecture.md) against a real phone. No
emulator speaks AOA, so this run is manual; every phone-side fault it finds
gets its own regression test without hardware. The plan is
[docs/plans/444.md](../plans/444.md).

## Ground rules

- Use a **dedicated test phone**: an Android phone with USB accessory support
  (`android.hardware.usb.accessory`) that nobody uses as their own phone.
  Never run this on a personal phone.
- Nothing in the run wipes, factory resets, flashes or enrolls the phone, and
  nothing makes the app a device owner. By hand you change only developer
  options and USB debugging, for the install; record how they were found and
  put them back. During the setup step the test runner (`XKeyTestRunner`) also
  changes the three animation scales, `stay_on_while_plugged_in` and
  `screen_off_timeout`, and restores them when it ends.
- adb is used only before the run (install, setup) and after it (evidence),
  over the cable. Wireless adb is not used.
- Record no device serial, IP address or host name. Where an example needs
  one, use an RFC 5737 address (for example `192.0.2.10`) or an RFC 2606
  name (for example `host.example`).

## Prerequisites

### Phone

- **Hardware and Android version:** USB accessory support
  (`android.hardware.usb.accessory`), Bluetooth LE, and Android 12 (API 31) or
  later.
- **App build:** the debug APK (`com.automatethethings.xkey.debug`) and its
  androidTest APK, from the app commit under test. `make e2e-device-usb` builds
  and installs both. The accessory filter is in every build variant; the setup
  step needs the debug one.
- **App data:** a fresh install with no PIN set. The probe sets an SO PIN and a
  user PIN and does not remove them.
- **Native USB Mode:** on. It is off by default, and while it is off the app
  ignores the accessory. The setup step turns it on.
- **Enterprise policy:** no policy on the phone that sets
  `phone_allow_native_usb` to false, and no policy the app cannot read. Either
  one keeps Native USB Mode off and makes the setup step fail.
- **Trusted Computing:** either **Enable Trusted Computing** off (the default)
  or **Trust New Devices** on (the default). Otherwise the first pairing is
  refused without a prompt.
- **xKey service able to start:** the app's Bluetooth permissions granted. The
  service starts by itself when the app opens only if they are. If the
  prompt starts the app, the accessory waits until the service is bound.
- **App unlocked:** xKey unlocked and not sealed for the whole sweep. While it
  is locked or sealed, requests that need the store are refused. The app lock
  can lock it when the screen turns off or after the idle timeout.
- **USB debugging:** on for the setup and for the logcat dump, which use adb.
  The accessory transport itself does not need it. Note whether developer
  options and USB debugging were on before.

### Desktop

This repository does not hold the desktop side, so these are requirements on
it. [docs/plans/443.md](../plans/443.md) plans them, and the names on this page
are the ones that plan gives. Check them against the probe before the run, and
record any difference in the results.

- **Host role:** the desktop must be the USB host and the phone the accessory.
- **Accessory identity:** the probe must send exactly manufacturer `xKey`, model
  `Desktop` and version `1.0`. The phone's accessory filter matches all three.
- **Probe:** a Linux host with libusb, a checkout of go-xkey at a known commit,
  and the probe built with its USB build tag, written `<usb tag>` below.
- **Flags:** the probe must accept `-transport usb`, `-usb-open-timeout` (the
  wait for the prompt tap, default 60 s), `-usb-enum-timeout` (the wait for the
  phone to come back as an accessory, default 10 s) and `-usb-serial` (picks one
  phone).
- **udev rule:** the user who runs the probe must be able to open the phone
  under its normal USB ID and under the accessory IDs `18d1:2d00` to
  `18d1:2d05`. The planned rule file is `70-xkey-aoa.rules`: copy it to
  `/etc/udev/rules.d/`, fill in the commented template line with the phone's
  normal vendor and product ID (from `lsusb`), then run
  `sudo udevadm control --reload` and `sudo udevadm trigger`.

### Setup machine and cable

- **Setup machine:** a checkout of this repository that can build the app, with
  adb. It can be the desktop host.
- **Cable:** a USB cable that carries data.

## Phone setup

1. Connect the phone to the setup machine over USB and accept the USB debugging
   prompt on the phone.
2. Note the app's user verification policy and attestation biometric policy, if
   the app is already installed, so that the teardown can restore them.
3. From this repository's root, at the commit under test:
   ```bash
   make e2e-device-usb
   ```
   It needs no desktop checkout (`make e2e-setup-usb` does the same after
   checking a go-xkey checkout at `GOXKEY_DIR`). It builds and installs both APKs
   and runs `NativeUsbSettingEnabler` with the instrumentation argument
   `settings app`, so that it changes the app's own settings. It turns on
   Native USB Mode through `UsbHsmSettingsRepository.setNativeUsbEnabled` (an
   audited write) and, for the run, sets the user verification policy to
   `DISABLED` and the attestation biometric policy to `NEVER`. It forwards no port.
4. Open the app, tap **Start xKey** if the service is not running, and grant the
   Bluetooth permissions it asks for.
5. Check that Settings shows **Native USB Mode** on.
6. Unplug the cable.

## Host run

Connect no other Android device to the host during the run.

Use one probe key for all runs, in one shell. Without it the probe makes a new
key each time and the phone treats every run as a new desktop. The key is
private: do not record it.

```bash
export XKEY_PROBE_STATIC_KEY="$(head -c 32 /dev/urandom | base64 -w0)"
```

Check the probe's overall time limit first (180 s in the TCP probe). If it covers
the prompts, tap promptly.

1. Open xKey on the phone and unlock it, or tap the accessory prompt after step 2
   and unlock it then. Keep it unlocked for every run on this page.
2. Plug the phone into the host.
3. From the go-xkey checkout on the host:
   ```bash
   go run -tags <usb tag> ./cmd/e2eprobe -transport usb 2>&1 | tee probe-run1.txt
   ```
   With more than one phone attached, add `-usb-serial` with the test phone's
   serial; do not record the serial. The probe must send the AOA identity
   `xKey` / `Desktop` / `1.0`, and the phone then re-enumerates as an accessory.
4. On the phone, tap the system accessory prompt to open xKey within the
   probe's `-usb-open-timeout`. Leave "use by default" unticked, so every check
   below sees the prompt; if it was ticked, say so in the note.
5. Tap the pairing SAS prompt on the phone once the probe shows the code.
6. Let the sweep finish and keep `probe-run1.txt`.

## Transport checks

Run each check in this order after the first sweep. Each is one step; its
expected result is in the results table.

Before every probe run, unplug the cable, wait until the phone shows no USB
connection, and plug it back in. The phone opens the accessory only when it
attaches, and a phone still in accessory mode does not attach again.

1. **Second run against the already paired desktop.** Replug, run the probe with
   the same key (`probe-run2.txt`) and tap the accessory prompt. No SAS prompt
   should appear.
2. **Detach and reattach.** Replug, start the probe (`probe-run3.txt`), tap the
   prompt and pull the cable during the sweep. Plug it back in, run the probe
   again (`probe-run4.txt`) and tap the prompt. Do not restart the app in
   between.
3. **Prompt tapped late.** Replug, start the probe (`probe-run5.txt`) and leave
   the prompt until the probe reports its timeout, then tap it. Replug, run the
   probe again (`probe-run6.txt`) and tap within the timeout.
4. **Native USB Mode off.** Unplug, turn **Native USB Mode** off in Settings, and
   plug back in. Run the probe (`probe-run7.txt`) and tap the prompt.

## Evidence

- The probe output of each run (`probe-run1.txt` to `probe-run7.txt`). This
  is the primary record.
- After the last check, unplug the cable and plug it back in so the phone
  comes up in its normal USB mode with adb. Then, on the phone, open the
  app's **Audit Log** and note the `SETTINGS_CHANGED` entries with setting
  `nativeUsb`: one from the setup (off to on) and one from check 4 (on to
  off).
- A logcat dump filtered to the app's process:
  ```bash
  adb logcat -d --pid "$(adb shell pidof com.automatethethings.xkey.debug)" > logcat-app.txt
  ```
  Dump it right after the run, before the buffer rolls over. If the app's
  process restarted during the run, the earlier lines are under the old pid;
  a missing log is recorded as such and does not fail a row the probe output
  proves.
- Before anything is recorded or shared, check the probe output and the
  logcat dump for a device serial, an IP address or a host name, and remove
  each one.

## Teardown

Tick each step in the results.

- Native USB Mode off in the app's Settings (check 4 leaves it off; confirm).
- The user verification and attestation biometric policies set back to what
  they were before the run.
- The desktop's pairing removed in the app.
- The debug app and its test APK uninstalled if the phone is handed back
  (`adb uninstall com.automatethethings.xkey.debug.test` then
  `adb uninstall com.automatethethings.xkey.debug`).
- The app's data cleared or the app uninstalled, after the evidence is saved.
  This removes the probe's PINs.
- `unset XKEY_PROBE_STATIC_KEY` in the host shell.
- Developer options and USB debugging as they were found.
- The udev rule left in place or removed from `/etc/udev/rules.d/` on the
  host, as the host's owner wants; say which.

## Results

### Run 1

| Field | Value |
|-------|-------|
| Date | - |
| App commit | - |
| App versionName | - |
| Desktop commit (go-xkey) | - |
| Probe build tag | - |
| Phone model | - |
| Android version | - |
| Host OS (distribution and kernel version only) | - |

Probe families, by the probe's own sections (go-xkey `cmd/e2eprobe`; check the
names against the probe before the run):

| Family | Checks | Expected | Result | Note |
|--------|--------|----------|--------|------|
| Pairing | `pairing.confirm` | A new desktop needs the SAS tap: before it a request answers `PAIRING_REQUIRED` (-32043), as the probe reports; `pairing.confirm` answers `PairingConfirmResult` | - | - |
| Base methods | `ping`, `getInfo`, `local.getCapabilities` | Passes over USB as over TCP | - | - |
| Asymmetric key lifecycle | Key lifecycle, ECDSA signatures verified on the desktop | Passes over USB as over TCP | - | - |
| ECDH cross-check | ECDH agreement checked on both sides | Passes over USB as over TCP | - | - |
| Symmetric | Hardware and software exportable round trips, HMAC | Passes over USB as over TCP | - | - |
| PIN family | PIN methods | Passes over USB as over TCP | - | - |
| What the xkmsd phone backend sends | The calls the xkmsd phone backend makes | Passes over USB as over TCP | - | - |
| PIV family | Desktop-side verification, certificate round trip | Passes over USB as over TCP | - | - |
| OATH family | Desktop-side TOTP cross-compute | Passes over USB as over TCP | - | - |
| Sync family | Sync methods | Passes over USB as over TCP | - | - |
| Backup round trip | Backup and restore | Passes over USB as over TCP | - | - |
| Key sharing | Key sharing methods | Passes over USB as over TCP | - | - |
| Attestation (informational) | Attestation | Reported as over TCP (informational) | - | - |
| Device enrollment | This phone as an enrollee | Passes over USB as over TCP; TPM-only methods are refused with -32036. The enrollment steps themselves are informational | - | - |
| FIDO2 listing | FIDO2 credential listing | Passes over USB as over TCP | - | - |
| Error handling | Error responses | Passes over USB as over TCP | - | - |
| Cleanup | Keys and state the sweep created removed | Passes over USB as over TCP | - | - |

USB-only checks (the probe must add them in USB mode; planned in [docs/plans/443.md](../plans/443.md)):

| Family | Checks | Expected | Result | Note |
|--------|--------|----------|--------|------|
| `PasswordStoreStatus` | Read-only status | Answers, served only on USB through `StreamPairingSession.routeTransportMethod`, and echoes the request's `generation` | - | - |
| `SealStoreStatus` | Read-only status | Answers, served only on USB through `StreamPairingSession.routeTransportMethod`, and echoes the request's `generation` | - | - |

Transport checks:

| Family | Checks | Expected | Result | Note |
|--------|--------|----------|--------|------|
| Detach and reattach | Cable pulled mid-sweep, plugged back in, prompt tapped | The probe reports the broken stream; after the reattach a new session is served without restarting the app (`UsbAccessoryServerSlot` dropped the old server) and the second sweep passes | - | - |
| Native USB Mode off | Setting off, probe run, prompt tapped | The accessory prompt still appears (the manifest filter matches) but the app opens nothing, and the probe's open times out with its "tap the accessory prompt" error (`XKeyGattService.onUsbAccessoryAttached` ignores the accessory) | - | - |
| Prompt tapped late | Tap after `-usb-open-timeout` | The probe fails with its timeout error and a re-run succeeds; a tap inside the timeout with a handshake over 10 s is not expected, since the phone's `StreamPairingSession.HANDSHAKE_TIMEOUT_MS` starts only after the open | - | - |
| Second run, paired desktop | Probe run again against the paired desktop | The identity exchange answers `[0x01 \| fingerprint]`; no SAS prompt | - | - |

User verification is Disabled for the run, so the fresh `PER_SESSION`
approval after a reattach is not re-proven live; `UsbAccessoryServerSlotTest`
covers it.

Evidence:

| Item | Recorded | Note |
|------|----------|------|
| Probe output, runs 1 to 7 | - | - |
| Audit Log `SETTINGS_CHANGED` `nativeUsb`, setup (off to on) | - | - |
| Audit Log `SETTINGS_CHANGED` `nativeUsb`, check 4 (on to off) | - | - |
| `adb logcat -d --pid` dump | - | - |
| No serial, IP address or host name in what is recorded | - | - |

Teardown:

- [ ] Native USB Mode off
- [ ] User verification and attestation biometric policies restored
- [ ] Desktop pairing removed in the app
- [ ] Debug app and test APK uninstalled (or phone kept for a re-run: say so)
- [ ] App data cleared or app uninstalled, after the evidence was saved
- [ ] `XKEY_PROBE_STATIC_KEY` unset in the host shell
- [ ] Developer options and USB debugging as found
- [ ] udev rule kept or removed on the host (say which)
