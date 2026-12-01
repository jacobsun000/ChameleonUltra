import ctypes
import subprocess
from pathlib import Path

import pytest
from fido2 import cbor
from test_authenticator import SRC

@pytest.fixture
def nfc(tmp_path):
    folder = Path(__file__).parent
    so = tmp_path / 'nfc.so'
    subprocess.run(['cc','-shared','-fPIC','-Wno-deprecated-declarations','-I',str(folder/'include'),'-I',str(SRC),
        *[str(SRC/(n+'.c')) for n in ('authenticator','cbor','platform_common','oath_sha1','transport','nfc')],
        str(folder/'platform_host.c'), str(folder/'nfc_host.c'), '-lcrypto','-o',str(so)],check=True)
    lib = ctypes.CDLL(str(so))
    lib.test_nfc_frame.restype = ctypes.c_size_t
    lib.test_erase()
    assert lib.authenticator_init()
    lib.test_nfc_start()
    return Link(lib)

class Link:
    def __init__(self,lib):
        self.lib=lib
        self.block=0
    def frame(self,data):
        out=ctypes.create_string_buffer(64)
        n=self.lib.test_nfc_frame(data,len(data),out)
        return out.raw[:n]
    def exchange(self,apdu):
        for offset in range(0,len(apdu),50):
            part=apdu[offset:offset+50]
            more=offset+len(part)<len(apdu)
            reply=self.frame(bytes([2|self.block|(0x10 if more else 0)])+part)
            self.block^=1
            if more:
                assert reply==bytes([0xa2|self.block])
        assert reply==b'\xf2\x0a'
        for _ in range(3):
            self.lib.auth_nfc_poll()
            self.lib.authenticator_touch()
        reply=self.frame(b'\xf2\x0a')
        result=b''
        while True:
            assert reply and reply[0]&0xe6==2
            assert len(reply)<=14
            result+=reply[1:]
            if not reply[0]&0x10:
                return result
            reply=self.frame(bytes([0xa2|((reply[0]&1)^1)]))
    def select(self):
        assert self.exchange(bytes.fromhex('00a4040008a0000006472f000100'))==b'FIDO_2_0\x90\x00'

def test_select_getinfo_fragmentation(nfc):
    nfc.select()
    response=nfc.exchange(bytes.fromhex('80100000010400'))
    assert response[-2:]==b'\x90\x00'
    assert response[0]==0
    assert cbor.decode(response[1:-2])[1]==['FIDO_2_0']

def test_not_selected_and_bad_apdu(nfc):
    assert nfc.exchange(bytes.fromhex('80100000010400'))==b'\x69\x99'
    nfc.select()
    assert nfc.exchange(bytes.fromhex('80100000050400'))==b'\x67\x00'

def test_reset_and_usb_arbitration(nfc):
    nfc.select()
    assert nfc.lib.auth_transport_claim(1)
    assert nfc.exchange(bytes.fromhex('80100000010400'))==b'\x69\x85'
    nfc.lib.auth_transport_release(1)
    nfc.lib.test_nfc_reset()
    nfc.block=0
    assert nfc.exchange(bytes.fromhex('80100000010400'))==b'\x69\x99'

def test_apdu_chaining(nfc):
    nfc.select()
    assert nfc.exchange(bytes.fromhex('901000000106'))==b'\x90\x00'
    payload=cbor.encode({1:1,2:1})
    response=nfc.exchange(bytes.fromhex('80100000')+bytes([len(payload)])+payload+b'\0')
    assert response==b'\0'+cbor.encode({3:8})+b'\x90\x00'

def test_fido_client_pin_registration_and_signature_over_nfc(nfc):
    from fido2.ctap2 import Ctap2, ClientPin
    from fido2.hid import CAPABILITY
    import hashlib
    import hmac

    class NfcDevice:
        capabilities = CAPABILITY.CBOR
        def call(self, cmd, request, *args):
            if len(request) <= 255:
                apdu = b'\x80\x10\0\0' + bytes([len(request)]) + request + b'\0'
            else:
                apdu = b'\x80\x10\0\0\0' + len(request).to_bytes(2, 'big') + request + b'\0\0'
            response = nfc.exchange(apdu)
            result = response[:-2]
            while response[-2] == 0x61:
                response = nfc.exchange(b'\0\xc0\0\0\0')
                result += response[:-2]
            assert response[-2:] == b'\x90\0'
            return result

    nfc.select()
    ctap = Ctap2(NfcDevice())
    pin = ClientPin(ctap)
    pin.set_pin('123456')
    token = pin.get_pin_token('123456')
    ch = hashlib.sha256(b'NFC registration').digest()
    tag = hmac.digest(token, ch, 'sha256')[:16]
    att = ctap.make_credential(ch, {'id': 'example.com'}, {'id': b'nfc-user', 'name': 'NFC'},
        [{'type': 'public-key', 'alg': -7}], options={'rk': True}, pin_uv_param=tag, pin_uv_protocol=1)
    assertion = ctap.get_assertion('example.com', ch, pin_uv_param=tag, pin_uv_protocol=1)
    att.auth_data.credential_data.public_key.verify(assertion.auth_data + ch, assertion.signature)
