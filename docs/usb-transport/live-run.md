# USB live run

> **Status: PLANNED** · Last verified: 2026-12-23
> The procedure and the results of a live run of the desktop conformance probe over the USB accessory (AOA) transport, on a dedicated test phone, never a personal phone.

The run cannot be done today: the probe has no USB mode. The phone side is in
place.

The run drives the desktop conformance probe, `cmd/e2eprobe` in the go-xkey
repository, over [the USB accessory transport](architecture.md) against a real phone. No
emulator speaks AOA, so this run is manual; every phone-side fault it finds
gets its own regression test without hardware. The plan is
[docs/plans/444.md](../plans/444.md).

## Ground rules

- Use a **dedicated test phone**: an Android phone with USB accessory support
  (`android.hardware.usb.accessory`) that nobody uses as their own phone.
  Accessory mode takes the phone's USB port away from adb for the length of
  the run. Never run this on a personal phone.
- Nothing in the run wipes, factory resets, flashes or enrolls the phone, and
  nothing makes the app a device owner. The only system settings it touches
  are developer options and USB debugging, for the install; record how they
  were found and put them back.
- adb is used only before the run (install, setup) and after it (evidence),
  over the cable. Wireless adb is not used.
- Record no device serial, IP address or host name. Where an example needs
  one, use an RFC 5737 address (for example `192.0.2.10`) or an RFC 2606
  name (for example `host.example`).

## Prerequisites

These desktop parts do not exist yet; [docs/plans/443.md](../plans/443.md)
plans them, and the names on this page are the ones that plan gives:

- the probe's USB mode and its build tag, written `<usb tag>` below;
- its flags `-transport usb`, `-usb-open-timeout` (default 60 s),
  `-usb-serial` and `-usb-enum-timeout`;
- the udev rule file `70-xkey-aoa.rules`.

Check the names against the probe before the run, and record any difference in
the results. The phone-side `NativeUsbSettingEnabler` and the
`make e2e-device-usb` and `make e2e-setup-usb` targets exist in this
repository.

The run needs:

- **Desktop:** a Linux host with libusb, a checkout of go-xkey at a known
  commit, and the probe built with the USB build tag.
- **udev rule:** `70-xkey-aoa.rules` from the desktop repository copied to
  `/etc/udev/rules.d/`, with the commented template line filled in with the
  phone's normal vendor and product ID (from `lsusb`), then
  `sudo udevadm control --reload` and `sudo udevadm trigger`.
- **Phone:** the dedicated test phone, with developer options and USB
  debugging on for the install (note whether they were on before).
- **APKs:** the debug APK and the androidTest APK built from the app commit
  under test.
- **Cable:** a data-capable USB cable.

## Phone setup

1. Connect the phone to the host over USB with adb and accept the USB
   debugging prompt on the phone.
2. From this repository's root, at the commit under test:
   ```bash
   make e2e-device-usb
   ```
   It needs no desktop checkout (`make e2e-setup-usb` does the same after
   checking a go-xkey checkout at `GOXKMS`). It installs both APKs and runs
   `NativeUsbSettingEnabler`, which turns on Native USB Mode through
   `UsbHsmSettingsRepository.setNativeUsbEnabled` (an audited write) and, for
   the run, sets the user verification policy to `DISABLED` and the attestation
   biometric policy to `NEVER`. It forwards no port. Note both policies before
   this step, so that the teardown can restore them.
3. Open the app and check that Settings shows **Native USB Mode** on.
4. Unplug the cable.

## Host run

1. From the go-xkey checkout on the host:
   ```bash
   go run -tags <usb tag> ./cmd/e2eprobe -transport usb 2>&1 | tee probe-run1.txt
   ```
   With more than one phone attached, add `-usb-serial` with the test phone's
   serial; do not record the serial.
2. Plug the phone into the host. The probe sends the AOA identity `xKey` /
   `Desktop` / `1.0`, and the phone re-enumerates as an accessory.
3. On the phone, tap the system accessory prompt to open xKey within the
   probe's `-usb-open-timeout` (default 60 s). Leave "use by default" unticked,
   so every check below sees the prompt; if it was ticked, say so in the note.
4. Tap the pairing SAS prompt on the phone once the probe shows the code.
5. Let the sweep finish and keep `probe-run1.txt`.

## Transport checks

Run each check in this order after the first sweep. Each is one step; its
expected result is in the results table.

1. **Second run against the already paired desktop.** Run the probe again
   (output to `probe-run2.txt`) and tap the accessory prompt. No SAS prompt
   should appear.
2. **Detach and reattach.** Start the probe again (`probe-run3.txt`) and pull
   the cable in the middle of the sweep. Plug it back in, run the probe once
   more (`probe-run4.txt`) and tap the accessory prompt. Do not restart the
   app in between.
3. **Prompt tapped late.** Start the probe (`probe-run5.txt`) and do not tap
   the accessory prompt until `-usb-open-timeout` has passed. Then run the
   probe again (`probe-run6.txt`) and tap within the timeout.
4. **Native USB Mode off.** In the app's Settings, turn **Native USB Mode**
   off. Run the probe (`probe-run7.txt`) and tap the accessory prompt.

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
| Pairing | `pairing.confirm` | A new desktop needs the SAS tap: before it a request answers `PAIRING_REQUIRED` (-32051), as the probe reports; `pairing.confirm` answers `PairingConfirmResult` | - | - |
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
| Device enrollment | This phone as an enrollee | Passes over USB as over TCP | - | - |
| FIDO2 listing | FIDO2 credential listing | Passes over USB as over TCP | - | - |
| Error handling | Error responses | Passes over USB as over TCP | - | - |
| Cleanup | Keys and state the sweep created removed | Passes over USB as over TCP | - | - |

USB-only checks (not in the probe yet; planned in [docs/plans/443.md](../plans/443.md)):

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
- [ ] Developer options and USB debugging as found
- [ ] udev rule kept or removed on the host (say which)
