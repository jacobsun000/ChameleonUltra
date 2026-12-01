# Experimental FIDO2 and OATH authenticator

Chameleon Ultra can expose a USB FIDO HID interface alongside its existing CDC
serial interface. Selecting the `AUTHENTICATOR` HF slot type enables the same
credential store over NFC. The normal browser/OS WebAuthn flow does not require
the Chameleon CLI.

This is experimental firmware, not a certified security key. Interoperability
and timing on physical USB/NFC hosts still require device testing. Keep another
authentication method enrolled while testing.

## Implemented scope

- CTAP2.0 over USB HID and ISO14443-A/ISO-DEP NFC: getInfo, makeCredential,
  getAssertion, getNextAssertion, ClientPIN protocol 1, and reset.
- ES256/P-256 credentials, SHA-256, device-generated private keys, and `none`
  attestation. There is no manufacturer attestation certificate or U2F support.
- 16 persistent FIDO credentials total, including non-discoverable credentials.
  Discoverable credentials with the same RP and user handle replace the previous
  discoverable credential. Different accounts remain separate.
- PIN setup/change, eight persistent retry attempts, temporary lockout after
  three failures until restart, and a 30-second PIN-token lifetime. Registration
  requires PIN verification once a PIN is configured. Account discovery and
  management always require a configured PIN. Normal allow-list assertions can
  use physical presence without a PIN when the relying party permits it.
- Either physical button confirms a pending request, consuming that button
  release instead of its configured slot action. The wait expires after 30
  seconds. NFC also requires a button; simply entering the RF field does not
  authorize a signature.
- Credential list/delete via authenticated vendor command `0x40`.
- 16 OATH accounts via authenticated vendor command `0x42`: SHA-1 HOTP/TOTP,
  six/eight digits, host-provided TOTP time step, persistent HOTP counter.
  HOTP increments are committed before returning a code.
- No normal command exports private keys or OATH seeds. USB and NFC serialize
  requests through one authenticator core. NFC selection alone does not block USB.

Standard credentialManagement, CTAP2.1 extensions, biometric verification, PIV,
OpenPGP, Yubico OTP, Yubico Authenticator compatibility, and a GUI are not included.
The OATH application uses a Chameleon-specific protocol, not the Yubico OATH AID.

## Security and persistence boundaries

Credential records live in dedicated FDS file `0x1300`, separate from ordinary
card-slot dumps. Each record has a SHA-256 checksum for corruption detection,
without changing the CRC policy for existing FDS records. All authenticator NFC slots refer to the same store; deleting a
slot does not delete credentials. Ordinary firmware factory erase can erase the
store. Flash-write failure prevents returning a new credential or an uncommitted
counter. A state-storage failure disables authentication until restart.

Secrets are stored in MCU flash, not in a secure element. This implementation
has no claim of protection against debug access, physical flash extraction,
malicious firmware, or the existing firmware update mechanism. PIN protection
controls protocol access; it is not encryption of the flash records. FDS updates
can leave obsolete records until garbage collection. Reset changes a persisted
generation and logically invalidates all prior credentials; it does **not**
guarantee physical erasure of old flash pages. Firmware upgrades must preserve
the authenticator record layout or implement an explicit migration; incompatible
state fails closed rather than silently resetting credentials.

The keys have no backup/export path. Removing a credential, resetting the
application, or losing the device can make its enrolled accounts inaccessible.

## Build and flash (Chameleon Ultra)

Run these commands from the repository root. The existing Docker builder includes
ARM GCC, Nordic packaging tools, and the repository signing-key workflow:

```sh
docker compose -f firmware/docker-compose.yml run --rm \
  -e 'MAKEFLAGS=APP_FW_VER_MAJOR=2 APP_FW_VER_MINOR=0' build-ultra
```

The explicit version variables let a checkout without release tags build. The
build script replaces `firmware/objects/` and produces
`firmware/objects/ultra-dfu-app.zip` (application update) as well as the full
package. Use the application package for an Ultra with the standard compatible
bootloader/SoftDevice. The previously compiled `application.hex`/`.bin` alone
are not the DFU ZIP expected by the flash script.

On the host, install Nordic `nrfutil` and its `device` and `nrf5sdk-tools`
commands if they are not already installed:

```sh
nrfutil install device nrf5sdk-tools
```

To package an already-built Ultra `application.hex` without rebuilding, use the
same application-only parameters as `firmware/build.sh`:

```sh
nrfutil nrf5sdk-tools pkg generate \
  --hw-version 0 --application firmware/objects/application.hex \
  --application-version 1 --sd-req 0x0100 \
  --key-file resource/dfu_key/chameleon.pem \
  firmware/objects/ultra-dfu-app.zip
```

Power off the device, hold **B**, and connect USB. LEDs **4 and 5** should blink.
Then run:

```sh
bash firmware/flash-dfu-app.sh
```

The script can also request DFU automatically when the normal serial interface
and Python `pyserial` are available. On Linux it uses `lsusb` to detect DFU.
After flashing, reconnect USB and proceed with PIN setup. This update has been
compiled and host-tested, but has not yet been flashed or validated on physical
hardware in this task.

## USB setup and management

Use a separate Python environment (Python 3.10 or newer):

```sh
python3 -m venv .venv-auth
.venv-auth/bin/pip install -r software/script/requirements-authenticator.txt
.venv-auth/bin/python software/script/chameleon_authenticator.py info
.venv-auth/bin/python software/script/chameleon_authenticator.py pin-set
```

On Linux, install `resource/driver/70-chameleon-authenticator.rules` using your
normal administrator workflow, reload udev rules, and reconnect the device if
HID access is denied. The rule grants the active local user's session access.
The existing CDC serial rules still apply independently.

```sh
# All sensitive management commands prompt for a PIN and a physical button.
.venv-auth/bin/python software/script/chameleon_authenticator.py credentials
.venv-auth/bin/python software/script/chameleon_authenticator.py credential-delete HEX_ID
.venv-auth/bin/python software/script/chameleon_authenticator.py pin-change

# Secret is prompted without echo; do not place it in shell history.
.venv-auth/bin/python software/script/chameleon_authenticator.py oath-add 'Example:alice'
.venv-auth/bin/python software/script/chameleon_authenticator.py oath-add 'Counter account' --hotp
.venv-auth/bin/python software/script/chameleon_authenticator.py oath-list
.venv-auth/bin/python software/script/chameleon_authenticator.py oath-code 'Example:alice'
.venv-auth/bin/python software/script/chameleon_authenticator.py oath-delete 'Example:alice'
```

Adding an existing OATH name replaces that account, including its HOTP counter.
Use `--digits 8` for eight-digit codes. TOTP defaults to a 30-second period;
`oath-code --period SECONDS` overrides it. Only SHA-1 OATH seeds are supported.
The CLI's `--device INDEX` resolves multiple connected Chameleon authenticators.
List operations are paginated, with a button confirmation for each page.

To reset **all FIDO and OATH records**, power-cycle and initiate this command
within ten seconds of authenticator startup, then press a button before the same
window closes:

```sh
.venv-auth/bin/python software/script/chameleon_authenticator.py reset --erase-all
```

## NFC setup

In the existing Chameleon serial CLI, choose an unused slot (example: slot 8):

```text
hw slot type -s 8 -t AUTHENTICATOR
hw slot enable -s 8 --hf
hw slot change -s 8
hw mode -e
hw slot store
```

Ensure that slot's HF emulation is enabled using the existing slot controls.
The slot has an ISO-DEP SAK and an ATS advertising FSC=64 and FWI=8. Responses
use frames small enough for a reader with the minimum FSD=16, with ISO-DEP
chaining. Long APDU responses also support GET RESPONSE. NFC requests are
processed in the main loop; WTX keeps the RF session alive while awaiting work.
Field loss and handler replacement reset the transport session.

The FIDO AID is `A0 00 00 06 47 2F 00 01`; SELECT returns `FIDO_2_0`. CTAP CBOR
uses `80 10 00 00`, with `90 10 00 00` for intermediate command-chaining APDUs.
Vendor OATH commands can use the same NFC CTAP channel, but the supplied CLI
currently uses USB HID. No mobile OATH client is supplied. NFC requires the
Chameleon to be powered; batteryless operation is not claimed.

## Vendor protocol

Commands `0x40` (credentials) and `0x42` (OATH) use canonical CBOR:

```text
{1: payloadBytes, 2: 1, 3: HMAC-SHA256(pinToken, commandByte || payloadBytes)[:16]}
```

`payloadBytes` is an encoded CBOR map. Key 1 is the operation:

| Command | Operation | Additional payload fields |
| --- | --- | --- |
| `0x40` | 1: list | 7: optional offset; returns up to 2 entries |
| `0x40` | 2: delete | 2: credential ID bytes |
| `0x42` | 1: list | 7: optional offset; returns up to 4 entries |
| `0x42` | 2: put | 2: name, 3: seed bytes, 4: digits, 5: HOTP boolean, 6: initial counter |
| `0x42` | 3: delete | 2: name |
| `0x42` | 4: calculate | 2: name, 6: TOTP time-step integer (ignored for HOTP) |

The returned first byte is a CTAP status. Success may be followed by CBOR.
Credential list entries are `{1:id, 2:rp, 3:userName, 4:resident}`. OATH entries
are `{2:name, 4:digits, 5:hotp}`. Calculation returns `{1:codeInteger, 2:digits}`.
Read/list operations also require a fresh button confirmation.

## Validation

The host harness builds the actual C core and transport sources using an
OpenSSL crypto adapter and simulated flash/RF/USB boundaries. It uses the
independent `python-fido2` implementation for PIN negotiation, request encoding,
and signature verification, plus RFC 4226/6238 OATH vectors.

```sh
.venv-auth/bin/pip install pytest
.venv-auth/bin/python -m pytest -q firmware/application/tests/authenticator
```

Build the Ultra application through the project's normal ARM build workflow.
For a checkout without version tags, pass explicit `APP_FW_VER_MAJOR` and
`APP_FW_VER_MINOR` to make. A successful host test or ARM build does not establish
hardware interoperability, RF timing, power-loss behavior on real flash, or
FIDO certification. Before relying on the feature, test on-device registration,
login, PIN lockout/restart, unplug/cancel, account deletion, and NFC authentication
on each intended browser/OS combination.
