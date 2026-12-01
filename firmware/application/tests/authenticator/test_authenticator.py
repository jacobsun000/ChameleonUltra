"""Protocol tests run the real firmware core with an OpenSSL/flash host adapter."""
import ctypes
import hashlib
import hmac
import os
from pathlib import Path
import subprocess

import pytest
from fido2 import cbor
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2, ClientPin
from fido2.hid import CAPABILITY

ROOT = Path(__file__).resolve().parents[4]
SRC = ROOT / 'firmware/application/src/authenticator'

@pytest.fixture(scope='session')
def lib(tmp_path_factory):
    so = tmp_path_factory.mktemp('auth') / 'auth.so'
    subprocess.run(['cc', '-shared', '-fPIC', '-Wno-deprecated-declarations', '-I', str(SRC),
        *[str(SRC / (n + '.c')) for n in ('authenticator', 'cbor', 'platform_common', 'oath_sha1')],
        str(Path(__file__).with_name('platform_host.c')), '-lcrypto', '-o', str(so)], check=True)
    lib = ctypes.CDLL(str(so))
    lib.authenticator_request.restype = ctypes.c_size_t
    lib.authenticator_request.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
    lib.authenticator_init.restype = ctypes.c_bool
    return lib

class Device:
    capabilities = CAPABILITY.CBOR
    def __init__(self, lib):
        self.lib = lib
        self.touch = True
    def raw(self, request):
        out = ctypes.create_string_buffer(1200)
        n = self.lib.authenticator_request(request, len(request), out, len(out))
        if n == 65535 and self.touch:
            self.lib.authenticator_touch()
            n = self.lib.authenticator_request(request, len(request), out, len(out))
        return n if n == 65535 else out.raw[:n]
    def call(self, cmd, request, *args):
        result = self.raw(request)
        assert isinstance(result, bytes)
        return result
    def vendor(self, cmd, token, data):
        payload = cbor.encode(data)
        envelope = {1: payload, 2: 1, 3: hmac.digest(token, bytes([cmd]) + payload, 'sha256')[:16]}
        response = self.raw(bytes([cmd]) + cbor.encode(envelope))
        if response[0]:
            raise CtapError(response[0])
        return cbor.decode(response[1:]) if len(response) > 1 else None

@pytest.fixture
def device(lib):
    lib.test_erase()
    assert lib.authenticator_init()
    return Device(lib)

def pin_client(device):
    ctap = Ctap2(device)
    pin = ClientPin(ctap)
    pin.set_pin('123456')
    token = pin.get_pin_token('123456')
    return ctap, pin, token

def register(ctap, token, user=b'user', rp='example.com'):
    ch = hashlib.sha256(b'client data').digest()
    return ctap.make_credential(ch, {'id': rp, 'name': 'Example'}, {'id': user, 'name': user.decode()},
        [{'type': 'public-key', 'alg': -7}], options={'rk': True},
        pin_uv_param=hmac.digest(token, ch, 'sha256')[:16], pin_uv_protocol=1)

def test_pin_register_assert_and_restart(device):
    ctap, pin, token = pin_client(device)
    att = register(ctap, token)
    credential = att.auth_data.credential_data
    assert att.fmt == 'none'
    ch = os.urandom(32)
    assertion = ctap.get_assertion('example.com', ch, pin_uv_param=hmac.digest(token, ch, 'sha256')[:16], pin_uv_protocol=1)
    credential.public_key.verify(assertion.auth_data + ch, assertion.signature)
    assert assertion.credential['id'] == credential.credential_id
    assert assertion.user['id'] == b'user'
    counter = assertion.auth_data.counter
    assert device.lib.authenticator_init()
    ctap = Ctap2(device)
    token = ClientPin(ctap).get_pin_token('123456')
    assertion = ctap.get_assertion('example.com', ch, pin_uv_param=hmac.digest(token, ch, 'sha256')[:16], pin_uv_protocol=1)
    credential.public_key.verify(assertion.auth_data + ch, assertion.signature)
    assert assertion.auth_data.counter > counter

def test_pin_lockout_persists(device):
    ctap, pin, token = pin_client(device)
    for i in range(8):
        if i in (3, 6):
            assert device.lib.authenticator_init()
            pin = ClientPin(Ctap2(device))
        with pytest.raises(CtapError):
            pin.get_pin_token('wrong')
    assert device.lib.authenticator_init()
    pin = ClientPin(Ctap2(device))
    assert pin.get_pin_retries()[0] == 0
    with pytest.raises(CtapError) as exc:
        pin.get_pin_token('123456')
    assert exc.value.code == CtapError.ERR.PIN_BLOCKED

def test_no_touch_no_creation(device):
    ctap, pin, token = pin_client(device)
    device.touch = False
    ch = bytes(32)
    request = b'\x01' + cbor.encode({1: ch, 2: {'id': 'example.com'}, 3: {'id': b'u'},
        4: [{'type': 'public-key', 'alg': -7}], 8: hmac.digest(token, ch, 'sha256')[:16], 9: 1})
    assert device.raw(request) == 65535
    device.lib.test_time(30001)
    response = device.raw(request)
    assert response[0] != 0
    device.lib.authenticator_cancel()
    device.touch = True
    token = pin.get_pin_token('123456')
    assert device.vendor(0x40, token, {1: 1}) == []

def test_rfc4226_hotp_and_delete(device):
    ctap, pin, token = pin_client(device)
    device.vendor(0x42, token, {1: 2, 2: 'RFC4226', 3: b'12345678901234567890', 4: 6, 5: True})
    expected = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489]
    for code in expected:
        assert device.vendor(0x42, token, {1: 4, 2: 'RFC4226'}) == {1: code, 2: 6}
    assert device.lib.authenticator_init()
    token = ClientPin(Ctap2(device)).get_pin_token('123456')
    assert device.vendor(0x42, token, {1: 1}) == [{2: 'RFC4226', 4: 6, 5: True}]
    device.vendor(0x42, token, {1: 3, 2: 'RFC4226'})
    assert device.vendor(0x42, token, {1: 1}) == []

def test_totp_rfc6238(device):
    ctap, pin, token = pin_client(device)
    device.vendor(0x42, token, {1: 2, 2: 'TOTP', 3: b'12345678901234567890', 4: 8})
    for timestamp, code in [(59,94287082),(1111111109,7081804),(1111111111,14050471),(1234567890,89005924),(2000000000,69279037),(20000000000,65353130)]:
        assert device.vendor(0x42, token, {1: 4, 2: 'TOTP', 6: timestamp // 30}) == {1: code, 2: 8}

def test_credential_management_and_pin_change(device):
    ctap, pin, token = pin_client(device)
    att = register(ctap, token)
    entries = device.vendor(0x40, token, {1: 1})
    assert entries[0][1] == att.auth_data.credential_data.credential_id
    pin.change_pin('123456', '654321')
    with pytest.raises(CtapError):
        device.vendor(0x40, token, {1: 1})
    token = pin.get_pin_token('654321')
    device.vendor(0x40, token, {1: 2, 2: entries[0][1]})
    assert device.vendor(0x40, token, {1: 1}) == []

def test_flash_failure_never_returns_credential(device):
    ctap, pin, token = pin_client(device)
    device.lib.test_fail_write(True)
    with pytest.raises(CtapError):
        register(ctap, token)
    device.lib.test_fail_write(False)
    assert device.vendor(0x40, token, {1: 1}) == []

def test_reset_invalidates_all_records(device):
    ctap, pin, token = pin_client(device)
    register(ctap, token)
    device.vendor(0x42, token, {1: 2, 2: 'seed', 3: b'secret'})
    ctap.reset()
    assert device.lib.authenticator_init()
    ctap, pin, token = pin_client(device)
    assert device.vendor(0x40, token, {1: 1}) == []
    assert device.vendor(0x42, token, {1: 1}) == []

def test_malformed_cbor(device):
    for payload in [b'\x01\xbf', b'\x01\xa1\x01', b'\x01\x5a\xff\xff\xff\xff', b'\x01\xa1\x01\xf9\x00\x00']:
        assert device.raw(payload)[0] == 0x12

def test_multiple_accounts_and_session_isolation(device):
    ctap, pin, token = pin_client(device)
    register(ctap, token, b'alice')
    register(ctap, token, b'bob')
    ch = bytes(32)
    first = ctap.get_assertion('example.com', ch, pin_uv_param=hmac.digest(token, ch, 'sha256')[:16], pin_uv_protocol=1)
    assert first.number_of_credentials == 2
    second = ctap.get_next_assertion()
    assert first.user['id'] != second.user['id']
    ctap.get_assertion('example.com', ch, pin_uv_param=hmac.digest(token, ch, 'sha256')[:16], pin_uv_protocol=1)
    device.lib.authenticator_set_session(123)
    with pytest.raises(CtapError):
        ctap.get_next_assertion()

def test_pagination_and_capacity(device):
    ctap, pin, token = pin_client(device)
    for i in range(16):
        register(ctap, token, f'user{i}'.encode())
    with pytest.raises(CtapError) as exc:
        register(ctap, token, b'overflow')
    assert exc.value.code == CtapError.ERR.KEY_STORE_FULL
    all_entries = []
    for offset in range(0, 16, 2):
        page = device.vendor(0x40, token, {1: 1, 7: offset})
        assert len(page) == 2
        all_entries.extend(page)
    assert len({row[1] for row in all_entries}) == 16
    register(ctap, token, b'user0')  # Replacing one resident account does not consume a slot.
    assert len(device.vendor(0x40, token, {1: 1})) == 2

def test_duplicate_keys_and_noncanonical_cbor(device):
    for payload in [b'\x06\xa2\x01\x01\x01\x02', b'\x06\xa2\x02\x01\x01\x01', b'\x06\xa1\x18\x01\x01']:
        assert device.raw(payload)[0] == 0x12

def test_rp_binding_and_exclusion(device):
    ctap, pin, token = pin_client(device)
    credential = register(ctap, token).auth_data.credential_data
    descriptor = {'type': 'public-key', 'id': credential.credential_id}
    with pytest.raises(CtapError) as exc:
        ctap.get_assertion('other.example', bytes(32), allow_list=[descriptor])
    assert exc.value.code == CtapError.ERR.NO_CREDENTIALS
    ch = bytes(32)
    with pytest.raises(CtapError) as exc:
        ctap.make_credential(ch, {'id': 'example.com'}, {'id': b'user'}, [{'type': 'public-key', 'alg': -7}],
            exclude_list=[descriptor], pin_uv_param=hmac.digest(token, ch, 'sha256')[:16], pin_uv_protocol=1)
    assert exc.value.code == CtapError.ERR.CREDENTIAL_EXCLUDED

def test_corrupt_record_fails_closed(device):
    ctap, pin, token = pin_client(device)
    register(ctap, token)
    device.lib.test_corrupt_record(0x100)
    assert not device.lib.authenticator_init()
    assert device.raw(b'\x04') == b'\x7f'
