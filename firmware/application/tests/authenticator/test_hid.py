import ctypes
import subprocess
from pathlib import Path

import pytest
from test_authenticator import SRC

@pytest.fixture
def hid(tmp_path):
    so = tmp_path / 'hid.so'
    subprocess.run(['cc', '-shared', '-fPIC', '-Wno-deprecated-declarations', '-I', str(SRC),
        *[str(SRC / (n + '.c')) for n in ('authenticator','cbor','platform_common','oath_sha1','transport','hid')],
        str(Path(__file__).with_name('platform_host.c')), str(Path(__file__).with_name('hid_host.c')),
        '-lcrypto', '-o', str(so)], check=True)
    lib = ctypes.CDLL(str(so))
    lib.test_erase()
    assert lib.authenticator_init()
    return lib

def send(lib, cid, command, data=b'', length=None):
    p = cid.to_bytes(4, 'big') + bytes([command | 0x80]) + (len(data) if length is None else length).to_bytes(2, 'big') + data
    lib.auth_hid_receive(p.ljust(64, b'\0'))

def drain(lib):
    for _ in range(40):
        lib.auth_hid_poll()
    packets = []
    for i in range(lib.test_hid_count()):
        p = ctypes.create_string_buffer(64)
        lib.test_hid_packet(i, p)
        packets.append(p.raw)
    lib.test_hid_clear()
    return packets

def init(lib):
    send(lib, 0xffffffff, 6, b'12345678')
    packets = drain(lib)
    assert packets[0][7:15] == b'12345678'
    return int.from_bytes(packets[0][15:19], 'big')

def test_init_ping_and_getinfo(hid):
    cid = init(hid)
    send(hid, cid, 1, b'hello')
    assert drain(hid)[0][7:12] == b'hello'
    send(hid, cid, 0x10, b'\x04')
    packets = drain(hid)
    assert packets[0][4] == 0x90
    assert packets[0][7] == 0
    assert len(packets) > 1

def test_fragmentation(hid):
    cid = init(hid)
    data = bytes(range(256)) * 4
    send(hid, cid, 1, data[:57], len(data))
    offset = 57
    seq = 0
    while offset < len(data):
        packet = cid.to_bytes(4, 'big') + bytes([seq]) + data[offset:offset+59]
        hid.auth_hid_receive(packet.ljust(64, b'\0'))
        offset += 59
        seq += 1
    packets = drain(hid)
    assembled = packets[0][7:] + b''.join(p[5:] for p in packets[1:])
    assert assembled[:len(data)] == data

def test_invalid_sequence_timeout_busy(hid):
    cid = init(hid)
    other = init(hid)
    send(hid, cid, 1, b'x'*57, 100)
    send(hid, other, 1, b'test')
    assert drain(hid)[0][7] == 6
    hid.auth_hid_receive((cid.to_bytes(4, 'big') + b'\x01').ljust(64, b'\0'))
    assert drain(hid)[0][7] == 4
    send(hid, cid, 1, b'x'*57, 100)
    hid.test_time(3001)
    assert drain(hid)[0][7] == 5

def test_nfc_arbitration(hid):
    cid = init(hid)
    assert hid.auth_transport_claim(2)
    send(hid, cid, 0x10, b'\x04')
    assert drain(hid)[0][7] == 6
    hid.auth_transport_release(2)
    send(hid, cid, 0x10, b'\x04')
    assert drain(hid)[0][7] == 0

def test_cancel_and_resync(hid):
    cid = init(hid)
    send(hid, cid, 0x10, b'\x07')
    hid.auth_hid_poll()
    send(hid, cid, 0x11)
    packets = drain(hid)
    assert packets[-1][7] == 0x2d
    send(hid, cid, 1, b'x'*57, 100)
    send(hid, cid, 6, b'resynced')
    assert drain(hid)[0][7:15] == b'resynced'
    send(hid, cid, 1, b'works')
    assert drain(hid)[0][7:12] == b'works'
