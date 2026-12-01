#!/usr/bin/env python3
"""Manage the experimental Chameleon Ultra FIDO2/OATH application over USB HID.

Install requirements-authenticator.txt. Browsers use standard FIDO2 directly;
this CLI is only needed for configuration and OATH codes. Secrets are prompted
without echo and are never accepted as command-line arguments.
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import sys
import threading
import time

from fido2 import cbor
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2, ClientPin
from fido2.hid import CtapHidDevice, CTAPHID

AAGUID = bytes.fromhex('4368616d656c656f6e0000000000000001')


def open_device(index):
    matches = []
    for device in CtapHidDevice.list_devices():
        try:
            ctap = Ctap2(device)
            if bytes(ctap.info.aaguid) == AAGUID:
                matches.append((device, ctap))
            else:
                device.close()
        except (CtapError, ValueError, OSError):
            device.close()
    if not matches:
        raise ValueError('No Chameleon authenticator found. Check USB HID permissions and firmware.')
    if index is None and len(matches) != 1:
        for device, _ in matches:
            device.close()
        raise ValueError(f'Found {len(matches)} authenticators; select one with --device INDEX (zero-based).')
    selected = 0 if index is None else index
    if selected < 0 or selected >= len(matches):
        for device, _ in matches:
            device.close()
        raise ValueError('Device index is out of range.')
    for i, (device, _) in enumerate(matches):
        if i != selected:
            device.close()
    return matches[selected]


def keepalive(status):
    if int(status) == 2:
        print('\rPress either Chameleon button to confirm...', end='', file=sys.stderr, flush=True)


def vendor(device, command, token, payload):
    encoded = cbor.encode(payload)
    tag = hmac.digest(token, bytes([command]) + encoded, hashlib.sha256)[:16]
    request = bytes([command]) + cbor.encode({1: encoded, 2: 1, 3: tag})
    event = threading.Event()
    timer = threading.Timer(35, event.set)
    timer.start()
    try:
        response = device.call(CTAPHID.CBOR, request, event, keepalive)
    finally:
        timer.cancel()
        print(file=sys.stderr)
    if not response:
        raise ValueError('Empty authenticator response.')
    if response[0]:
        raise CtapError(response[0])
    return cbor.decode(response[1:]) if len(response) > 1 else None


def entries(device, command, token):
    offset = 0
    while True:
        page = vendor(device, command, token, {1: 1, 7: offset})
        yield from page
        limit = 2 if command == 0x40 else 4
        if len(page) < limit:
            return
        offset += len(page)


def new_pin():
    pin = getpass.getpass('New PIN (4+ characters, at most 63 UTF-8 bytes): ')
    if pin != getpass.getpass('Repeat new PIN: '):
        raise ValueError('PINs do not match.')
    if len(pin) < 4 or len(pin.encode()) > 63 or '\0' in pin:
        raise ValueError('Invalid PIN length or embedded NUL.')
    return pin


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--device', type=int, help='Zero-based index when multiple authenticators are connected')
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('info')
    sub.add_parser('pin-set')
    sub.add_parser('pin-change')
    sub.add_parser('credentials')
    delete = sub.add_parser('credential-delete')
    delete.add_argument('credential_id', help='Hex credential ID from credentials')
    sub.add_parser('oath-list')
    add = sub.add_parser('oath-add')
    add.add_argument('name', help='Account label (at most 63 UTF-8 bytes)')
    add.add_argument('--hotp', action='store_true', help='Use HOTP instead of TOTP')
    add.add_argument('--digits', type=int, choices=(6, 8), default=6)
    add.add_argument('--counter', type=int, default=0)
    for command in ('oath-delete', 'oath-code'):
        item = sub.add_parser(command)
        item.add_argument('name')
        if command == 'oath-code':
            item.add_argument('--period', type=int, default=30, help='TOTP period in seconds; ignored for HOTP')
    reset = sub.add_parser('reset')
    reset.add_argument('--erase-all', action='store_true', required=True,
                       help='Acknowledge deletion of all FIDO and OATH credentials; power-cycle first')
    return p


def run(args, device, ctap):
    if args.command == 'info':
        print(f'AAGUID: {ctap.info.aaguid}')
        print(f'Protocols: {", ".join(ctap.info.versions)}')
        print(f'PIN configured: {ctap.info.options.get("clientPin", False)}')
        print('Experimental firmware; 16 FIDO credentials and 16 SHA-1 OATH accounts.')
        return
    client = ClientPin(ctap)
    if args.command == 'pin-set':
        client.set_pin(new_pin())
        print('PIN configured.')
        return
    if args.command == 'pin-change':
        old = getpass.getpass('Current PIN: ')
        client.change_pin(old, new_pin())
        print('PIN changed.')
        return
    if args.command == 'reset':
        print('Press a button within 10 seconds of power-on to erase all authenticator credentials.', file=sys.stderr)
        ctap.reset(on_keepalive=keepalive)
        print('\nAuthenticator reset.')
        return
    token = client.get_pin_token(getpass.getpass('Authenticator PIN: '))
    if args.command == 'credentials':
        for row in entries(device, 0x40, token):
            print(f'{row[1].hex()}  RP={row[2]!r}  user={row[3]!r}  resident={row[4]}')
    elif args.command == 'credential-delete':
        identifier = bytes.fromhex(args.credential_id)
        if len(identifier) != 32:
            raise ValueError('Credential ID must contain 32 bytes.')
        vendor(device, 0x40, token, {1: 2, 2: identifier})
        print('Credential deleted.')
    elif args.command == 'oath-list':
        for row in entries(device, 0x42, token):
            print(f'{row[2]!r}  {"HOTP" if row[5] else "TOTP"}  {row[4]} digits  SHA-1')
    elif args.command == 'oath-add':
        if not args.name or len(args.name.encode()) > 63 or '\0' in args.name:
            raise ValueError('Account name must contain 1–63 UTF-8 bytes.')
        if not 0 <= args.counter < 2**63:
            raise ValueError('Counter must be in 0..2^63-1.')
        text = ''.join(getpass.getpass('Base32 secret (SHA-1): ').split()).upper().rstrip('=')
        secret = base64.b32decode(text + '=' * ((-len(text)) % 8))
        if not 1 <= len(secret) <= 64:
            raise ValueError('Secret must contain 1–64 decoded bytes.')
        vendor(device, 0x42, token, {1: 2, 2: args.name, 3: secret, 4: args.digits, 5: args.hotp, 6: args.counter})
        print('OATH account saved (an existing account with this name is replaced).')
    elif args.command == 'oath-delete':
        vendor(device, 0x42, token, {1: 3, 2: args.name})
        print('OATH account deleted.')
    elif args.command == 'oath-code':
        if args.period <= 0:
            raise ValueError('Period must be positive.')
        result = vendor(device, 0x42, token, {1: 4, 2: args.name, 6: int(time.time()) // args.period})
        print(f'{result[1]:0{result[2]}d}')


def main():
    args = parser().parse_args()
    device = None
    try:
        device, ctap = open_device(args.device)
        run(args, device, ctap)
    except (ValueError, OSError, CtapError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('\nCancelled.', file=sys.stderr)
        return 130
    finally:
        if device is not None:
            device.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
