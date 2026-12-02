# Chameleon Ultra FIDO2/OATH handoff

Updated: 2026-12-01 (America/Chicago).

## User proposal and requirements

The user proposed adding a YubiKey-like hardware authenticator to Chameleon
Ultra firmware, with software changes where necessary. They specifically wanted
an initial survey of YubiKey features (private-key storage, TOTP, etc.), and
suggested NFC for a convenient phone experience while also supporting USB.

After the survey, the user explicitly requested implementation of these stages:

1. USB FIDO2 core: registration, authentication, random/key management, physical
   confirmation, PIN with retry limits, and reset.
2. Discoverable credentials and credential management, including deletion.
3. NFC transport using the same authenticator core and credential store as USB.
4. OATH-TOTP/HOTP with CLI provisioning, account listing, and code display.

The user said: **"If you have any questions during implementation, ask me first."**
Three architectural questions were asked and all three were explicitly approved:

- An experimental authenticator on the existing hardware and reflashable firmware
  is acceptable. Normal interfaces must not export secrets, but YubiKey-level
  physical extraction/malicious firmware protection is not promised.
- Add a separate authenticator NFC slot type. USB FIDO2 remains available
  independently of the selected NFC slot.
- Provide an in-repository CLI first. A GUI can follow later; compatibility with
  Yubico Authenticator is not promised.

The user subsequently requested a Git commit and usage/flash instructions, then
this handoff document, followed by committing and pushing the work to the remote.
Do not treat that as authorization to flash a physical device or register keys
in the user's real accounts without a relevant subsequent request.

## Instructions for the next agent

- Use conventional commits and commit only your own changes unless told otherwise.
- Project comments, documentation, and commit messages should be in English.
- User-facing final summaries should be in simplified Chinese.
- Ask the user about consequential unresolved implementation choices; the three
  decisions above are already approved and should not be re-asked.
- On this machine (`arch`), launch a requested remote GUI using
  `/home/jacob/.local/bin/rgui <program> [arguments...]`. This targets the active
  Hyprland remote display on workspace 28.
- Do not mistake passing host tests or successful linking for real-device
  interoperability or a security/conformance audit.

## Repository and Git state

- Repository: `/home/jacob/Projects/github/ChameleonUltra`.
- Branch: `main`.
- Remote: `origin`, `git@github.com:jacobsun000/ChameleonUltra.git`.
- Implementation commit: `30418d2`,
  `feat(authenticator): add experimental USB and NFC FIDO2 with OATH`.
- That commit contains 41 changed files: firmware, CLI, tests, Linux HID rule,
  README link, and `docs/authenticator.md`.
- At the start of this handoff-writing task, the working tree was clean and the
  local tracking reference `origin/main` also pointed at `30418d2`. This is a
  local observation, not independent proof of the remote server's state.
- This handoff will be a separate commit. Use Git history and the final push
  result to identify its hash and current remote state rather than assuming a
  hash embedded in this file.

## What has been implemented

### Authenticator core

- CTAP2.0 commands: getInfo, makeCredential, getAssertion, getNextAssertion,
  ClientPIN protocol 1, and reset.
- ES256/P-256 credentials, SHA-256, device-generated private keys, and `none`
  attestation. A project-specific AAGUID identifies this experimental firmware;
  it is not a manufacturer attestation or certification claim.
- 16 persistent FIDO credentials total, including non-discoverable credentials.
  A resident credential for an existing RP/user handle replaces that account's
  prior resident credential.
- PIN setup/change, eight persistent retry attempts, temporary lockout after
  three failed attempts until restart, and a 30-second PIN-token lifetime.
- Registration requires PIN verification once a PIN is configured. Account
  discovery and management require PIN verification. Allow-list assertions can
  use physical confirmation without a PIN when the RP permits it.
- Pending requests require physical button confirmation and time out after 30
  seconds. The main loop consumes the confirmation release instead of running
  its normal slot action. NFC also requires a button, not just a tap.
- Reset must be initiated and confirmed within ten seconds of startup; it
  invalidates both FIDO and OATH records.

### Storage and crypto

- Dedicated FDS file `0x1300`, independent of ordinary card-slot dumps.
- Per-record SHA-256 checksums detect corruption without changing global FDS CRC
  settings (which could invalidate existing card data).
- Flash writes must succeed before returning a new credential or counter value.
  PIN attempts are persisted before checking a PIN; HOTP increments and the
  signature counter are persisted before returning results.
- Records use a persisted generation for logical reset. Incompatible/corrupt
  records fail closed rather than silently resetting the authenticator.
- Nordic SDK crypto backend for RNG, hashing, HMAC, P-256 signing and ECDH.
  The SDK CC310 AES backend exposes only AES-128, so PIN protocol AES-256-CBC
  uses the already-bundled Oberon library.
- No normal key/seed export API. Secrets reside in MCU flash without at-rest
  encryption. PIN access control does not defend against physical flash access,
  malicious firmware, or the existing firmware-update trust model.
- Reset is logical invalidation, not guaranteed physical erasure. Old FDS
  records can remain until garbage collection. No backup/export feature exists.

### USB and NFC

- FIDO HID added alongside the existing CDC serial interface: USB interface 2,
  IN/OUT endpoint 3, 64-byte reports.
- HID INIT, PING, CBOR, CANCEL, error responses, fragmentation, channel handling,
  timeout and keepalive support. A USB-active 50 ms timer wakes the main loop
  for timeouts/keepalives even with an idle host.
- Shared transport ownership prevents simultaneous USB/NFC core transactions.
  Multi-assertion state is scoped to the transport session.
- New HF slot type `AUTHENTICATOR` / `3002` in firmware and the existing CLI enum.
  All such slots share one credential store; deleting a slot does not delete it.
- A separate NFC ISO-DEP transport was added instead of relying on the existing
  generic emulator's incomplete response/wait handling.
- FIDO AID `A0 00 00 06 47 2F 00 01`; SELECT returns `FIDO_2_0`.
- NFC command/response chaining, short/extended APDUs, GET RESPONSE, CID handling,
  duplicate/retransmission handling, WTX, and reset on field loss or handler
  replacement. ATS advertises FSC=64/FWI=8; transmit frames fit minimum FSD=16.
- Crypto and storage execute in the main loop, not in the NFCT interrupt.
- Powered operation only; batteryless NFC is not claimed.

### Management and OATH

- PIN-authenticated vendor command `0x40` lists/deletes FIDO credentials.
- PIN-authenticated vendor command `0x42` lists/adds/deletes/calculates OATH.
- 16 SHA-1 HOTP/TOTP accounts, six/eight digits, host-provided TOTP time step.
- Account names replace existing OATH entries, including their HOTP counters.
- Management also requires a fresh physical confirmation. Lists are paginated:
  two credential entries or four OATH entries per page.
- Standalone USB HID CLI: `software/script/chameleon_authenticator.py`.
  Optional dependency file: `software/script/requirements-authenticator.txt`.
- CLI commands: `info`, `pin-set`, `pin-change`, `credentials`,
  `credential-delete`, `oath-list`, `oath-add`, `oath-delete`, `oath-code`, `reset`.
  PINs/seeds use hidden prompts, not command-line arguments.
- Linux HID access rule: `resource/driver/70-chameleon-authenticator.rules`.
- Vendor OATH can traverse the same NFC CTAP channel, but the supplied CLI uses
  USB only. There is no mobile OATH application.

## Source map

| Path | Responsibility |
| --- | --- |
| `firmware/application/src/authenticator/authenticator.c` | CTAP core, PIN, credentials, OATH management |
| `firmware/application/src/authenticator/cbor.c` | Bounded canonical CBOR reader/writer, UTF-8 validation |
| `firmware/application/src/authenticator/platform_common.c` | Wiping, constant-time equality, record checksums |
| `firmware/application/src/authenticator/platform_nrf.c` | Nordic/Oberon crypto, FDS, RTC time conversion |
| `firmware/application/src/authenticator/oath_sha1.c` | SHA-1 HMAC for OATH compatibility |
| `firmware/application/src/authenticator/hid.c`, `usb.c` | Portable HID protocol and Nordic USB adapter |
| `firmware/application/src/authenticator/nfc.c` | ISO-DEP/APDU transport and slot callbacks |
| `firmware/application/src/authenticator/transport.c` | Core ownership arbitration |
| `firmware/application/src/app_main.c`, `usb_main.c` | Initialization, polling, confirmation, USB lifecycle |
| `firmware/application/src/rfid/nfctag/` | Slot registration and field/handler reset integration |
| `firmware/application/tests/authenticator/` | Host crypto/storage/transport harness and tests |
| `software/script/chameleon_authenticator.py` | New management CLI |
| `docs/authenticator.md` | Detailed usage, protocol, build/flash instructions and limitations |

## Completed validation and limits of the evidence

The final implementation passed **24 pytest tests** using the actual C core and
portable transport code with host adapters. The harness uses OpenSSL, simulated
flash/USB/RF, and the independent `python-fido2` client. Coverage includes:

- PIN negotiation, PIN change, lockout across simulated restart.
- Credential registration, cryptographic verification of returned signatures,
  persistence/restart, RP binding, exclusion, multiple-account enumeration,
  session isolation, capacity and pagination.
- Flash-write failure, corrupt-record failure, reset invalidation, absent touch,
  malformed/noncanonical/duplicate-key CBOR.
- RFC 4226 HOTP and RFC 6238 TOTP vectors.
- HID fragmentation, sequencing, timeout, channel contention, cancel/resync.
- NFC selection, APDU chaining, ISO-DEP response fragmentation, malformed APDUs,
  session reset and USB/NFC arbitration.
- Independent FIDO client PIN setup, registration, and signature verification
  over the simulated NFC APDU path.

A deterministic **20,000-input** random-input smoke harness ran under AddressSanitizer
and UndefinedBehaviorSanitizer without reported errors. This is not exhaustive
fuzzing. CLI help, Python compilation, slot enum selection, and `git diff --check`
also passed. The entire pre-existing project regression suite was not run.

ARM application builds passed for Ultra and Lite. Final size output:

| Target | text | data | bss |
| --- | ---: | ---: | ---: |
| Ultra | 346000 | 756 | 136396 |
| Lite | 291016 | 692 | 121992 |

**No physical device has been flashed or tested in this task.** Host crypto uses
OpenSSL, not the actual Nordic/Oberon execution path; mocks do not prove NFCT
interrupt timing, USB enumeration, flash power-loss behavior, or browser/OS
compatibility. No FIDO conformance suite, certification, or independent security
audit has been completed.

## Not implemented / not delivered

- U2F/CTAP1, standard CTAP credentialManagement, CTAP2.1 extensions, PIN protocol 2.
- Hardware-backed secure storage, boot-chain hardening, debug-port protection,
  flash encryption, physical secure erase, key backup or export.
- Manufacturer attestation certificates, biometric verification, certification.
- OATH SHA-256/SHA-512, Yubico OATH AID/API or Yubico Authenticator compatibility.
- PIV, OpenPGP, Yubico OTP, static passwords, challenge-response application.
- GUI or mobile OATH client; NFC-backed management in the supplied CLI.
- A generated DFU ZIP, full bootloader/SoftDevice build, or actual flashing.
  The documented Docker/DFU workflows were inspected but not executed end to end.
- Real browser registration/login, real smartphone NFC tests, power-loss testing,
  and on-device regression checks of existing RFID/CDC/BLE behavior.

## Follow-up priorities and review points

1. Independently review the implementation before treating it as a daily-use
   security key. Acceptance of an experimental threat model is not acceptance
   of undiscovered protocol or implementation defects.
2. Build/package a DFU application update, then arrange real-device validation
   with the user. Start with disposable test credentials and verify recovery.
3. Test USB enumeration/HID plus CDC coexistence, PIN setup/change, touch,
   cancellation, reconnect, counter persistence, and lockout across power cycles.
4. Test NFC on the intended phone/OS/browser combinations: WTX timing,
   chaining/retransmission, field loss during pending work, and switching slots.
5. Check disabled-button settings: the existing debounce handler still gates
   press/release events on `SettingsButtonDisable`, while confirmation consumes
   release events later in the main loop. This was observed in source, has not
   been repaired or hardware-tested, and may prevent confirmation when buttons
   are configured as disabled. Review stale/held-button behavior as well.
6. Check full storage, garbage collection, interrupted writes, schema upgrades,
   checksum failure, and reset recovery on actual flash.
7. Review NFC error/session cleanup and USB channel/queue behavior beyond the
   covered happy paths. Host mocks do not reproduce interrupt concurrency.
8. Review the shared `nfc_14a.c` changes (reset callback on field loss and before
   handler replacement) against existing tag emulation modes.
9. Decide with the user whether standard credential management, broader CTAP
   compatibility, GUI/mobile support, or stronger hardware protection is next.

## Reproducing the existing local checks

Temporary tools created during implementation (may disappear; verify first):

- `/tmp/chameleon-toolchain/bin/arm-none-eabi-gcc` (GNU Arm 12.2.1).
- `/tmp/chameleon-auth-venv/bin/python` (`fido2`, `pytest`).
- `/tmp/chameleon-auth-build.log`, `/tmp/chameleon-auth-lite-build.log`.
- `/tmp/chameleon-auth-fuzz` (sanitizer smoke executable).
- Ultra outputs: `firmware/objects/application.hex`, `.bin`, `.out`.
- Lite outputs: `/tmp/chameleon-auth-lite-objects/`.

```sh
/tmp/chameleon-auth-venv/bin/python -m pytest -q firmware/application/tests/authenticator

make -C firmware/application -j4 \
  GNU_INSTALL_ROOT=/tmp/chameleon-toolchain/bin/ GNU_VERSION=12.2.1 \
  APP_FW_VER_MAJOR=2 APP_FW_VER_MINOR=0

make -C firmware/application -j4 CURRENT_DEVICE_TYPE=lite \
  OUTPUT_DIRECTORY=/tmp/chameleon-auth-lite-objects \
  GNU_INSTALL_ROOT=/tmp/chameleon-toolchain/bin/ GNU_VERSION=12.2.1 \
  APP_FW_VER_MAJOR=2 APP_FW_VER_MINOR=0

clang -g -fsanitize=address,undefined -Wno-deprecated-declarations \
  -I firmware/application/src/authenticator \
  firmware/application/src/authenticator/{authenticator,cbor,platform_common,oath_sha1}.c \
  firmware/application/tests/authenticator/{platform_host,fuzz_smoke}.c \
  -lcrypto -o /tmp/chameleon-auth-fuzz
ASAN_OPTIONS=detect_leaks=0 /tmp/chameleon-auth-fuzz
```

The checkout had no matching release tags, hence explicit version overrides.
The system lacked a usable ARM compiler and `nrfutil`; a minimal ARM toolchain
was extracted into `/tmp`. A full extraction hit the tool environment's quota,
so only the required compiler/libraries were retained. Docker socket access was
denied in the ordinary sandbox; Docker was not used for the completed builds.
Git metadata is read-only in the ordinary sandbox; staging/committing required
the approved escalated execution path. Do not overwrite user changes or force
push if the remote has advanced.

## User workflow reference

See `docs/authenticator.md` for executable commands. In order:

1. Build/package `ultra-dfu-app.zip` with the existing Docker builder, or package
   the already-built Ultra HEX using `nrfutil nrf5sdk-tools pkg generate`.
2. Enter DFU: power off, hold B, plug USB; LEDs 4/5 blink. Run
   `bash firmware/flash-dfu-app.sh` with the appropriate host tools installed.
3. Install the optional Python dependencies and, if needed on Linux, the new
   HID udev rule. Reconnect USB; run the new CLI's `info` then `pin-set`.
4. Use the browser/OS external-security-key flow for registration/login.
5. In the original serial CLI, connect and configure an unused slot, for example:

   ```text
   hw connect
   hw slot type -s 8 -t AUTHENTICATOR
   hw slot enable -s 8 --hf
   hw slot change -s 8
   hw mode -e
   hw slot store
   ```

6. Use the new USB CLI's `oath-add`, `oath-code`, and `oath-list` for OATH;
   `credentials` and `credential-delete` for FIDO management. PIN and physical
   confirmation are required. The user was shown these steps, but none were
   performed against physical hardware by the agent.
