#!/usr/bin/env python3
"""Known-answer tests for the mbusd gateway (the binary upstream's CMake build produces).

Each case starts the real daemon on a pseudo-terminal (the RTU serial line) and a loopback TCP port,
then plays the Modbus TCP client and the RTU slave and asserts the exact bytes on both sides: the
RTU request mbusd writes (PDU + CRC16) and the Modbus TCP response it returns. Prints one
`PASS <case>` / `FAIL <case>: <why>` line per case; mayhem/test.sh counts them.

  mbusd_kat.py <path to mbusd>
"""

import os
import select
import socket
import struct
import subprocess
import sys
import time
import tty

MBUSD = sys.argv[1]


def crc16(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return bytes([crc & 0xFF, crc >> 8])


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Gateway:
    def __init__(self, *extra):
        self.master, slave = os.openpty()
        tty.setraw(self.master)
        self.port = free_port()
        self.proc = subprocess.Popen(
            [MBUSD, '-d', '-L', '-', '-v', '0', '-p', os.ttyname(slave), '-s', '115200', '-A', '127.0.0.1',
             '-P', str(self.port), '-R', '5', '-W', '300', '-T', '0', *extra],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(slave)
        deadline = time.time() + 5
        while True:
            try:
                socket.create_connection(('127.0.0.1', self.port), timeout=1).close()
                break
            except OSError:
                if time.time() > deadline or self.proc.poll() is not None:
                    raise RuntimeError('gateway did not start listening')
                time.sleep(0.05)

    def client(self):
        c = socket.create_connection(('127.0.0.1', self.port), timeout=2)
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return c

    def rtu_read(self, n, wait=2.0):
        buf = b''
        end = time.time() + wait
        while len(buf) < n and time.time() < end:
            r, _, _ = select.select([self.master], [], [], max(0, end - time.time()))
            if r:
                buf += os.read(self.master, n - len(buf))
        return buf

    def rtu_write(self, data):
        os.write(self.master, data)

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        os.close(self.master)


def mbap(tid, unit, pdu):
    return struct.pack('>HHHB', tid, 0, len(pdu) + 1, unit) + pdu


def recv_frame(c):
    hdr = b''
    while len(hdr) < 6:
        chunk = c.recv(6 - len(hdr))
        if not chunk:
            return hdr
        hdr += chunk
    n = struct.unpack('>H', hdr[4:6])[0]
    body = b''
    while len(body) < n:
        chunk = c.recv(n - len(body))
        if not chunk:
            break
        body += chunk
    return hdr + body


def expect(what, got, want):
    if got != want:
        raise AssertionError(f'{what}: got {got.hex()} want {want.hex()}')


def transact(g, c, tid, unit, pdu, reply_pdu, echo=False, crc_ok=True):
    """Send one request, check the RTU frame mbusd writes, answer, return the TCP response."""
    c.sendall(mbap(tid, unit, pdu))
    rtu = bytes([unit]) + pdu
    expect('RTU request', g.rtu_read(len(rtu) + 2), rtu + crc16(rtu))
    if reply_pdu is not None:
        out = bytes([unit]) + reply_pdu
        crc = crc16(out) if crc_ok else bytes(b ^ 0xFF for b in crc16(out))
        g.rtu_write((rtu + crc16(rtu) if echo else b'') + out + crc)
    return recv_frame(c)


CASES = []


def case(fn):
    CASES.append(fn)
    return fn


@case
def read_holding_registers(g):
    c = g.client()
    resp = transact(g, c, 1, 1, bytes.fromhex('03 0000 0002'), bytes.fromhex('03 04 000a 000b'))
    expect('TCP response', resp, mbap(1, 1, bytes.fromhex('03 04 000a 000b')))


@case
def read_coils(g):
    c = g.client()
    resp = transact(g, c, 7, 17, bytes.fromhex('01 0013 0013'), bytes.fromhex('01 03 cd6b05'))
    expect('TCP response', resp, mbap(7, 17, bytes.fromhex('01 03 cd6b05')))


@case
def write_single_register(g):
    c = g.client()
    resp = transact(g, c, 0x1234, 1, bytes.fromhex('06 0001 0003'), bytes.fromhex('06 0001 0003'))
    expect('TCP response', resp, mbap(0x1234, 1, bytes.fromhex('06 0001 0003')))


@case
def write_multiple_registers(g):
    c = g.client()
    resp = transact(g, c, 2, 1, bytes.fromhex('10 0001 0002 04 000a 0102'), bytes.fromhex('10 0001 0002'))
    expect('TCP response', resp, mbap(2, 1, bytes.fromhex('10 0001 0002')))


@case
def read_write_multiple_registers(g):
    c = g.client()
    pdu = bytes.fromhex('17 0003 0002 000e 0001 02 00ff')
    resp = transact(g, c, 3, 1, pdu, bytes.fromhex('17 04 0001 0002'))
    expect('TCP response', resp, mbap(3, 1, bytes.fromhex('17 04 0001 0002')))


@case
def slave_exception_passthrough(g):
    c = g.client()
    resp = transact(g, c, 4, 1, bytes.fromhex('03 0100 0001'), bytes.fromhex('83 02'))
    expect('TCP response', resp, mbap(4, 1, bytes.fromhex('83 02')))


@case
def bad_crc_gives_exception_4(g):
    c = g.client()
    resp = transact(g, c, 5, 1, bytes.fromhex('03 0000 0001'), bytes.fromhex('03 02 1234'), crc_ok=False)
    expect('TCP response', resp, mbap(5, 1, bytes.fromhex('83 04')))


@case
def no_reply_gives_exception_0b(g):
    c = g.client()
    resp = transact(g, c, 6, 1, bytes.fromhex('04 0000 0001'), None)
    expect('TCP response', resp, mbap(6, 1, bytes.fromhex('84 0b')))


@case
def bad_protocol_id_drops_connection(g):
    c = g.client()
    c.sendall(bytes.fromhex('0001 0005 0006 01 03 0000 0001'))
    try:
        data = c.recv(16)
    except ConnectionResetError:
        data = b''
    if data != b'':
        raise AssertionError('connection not closed on protocol id 5')
    if g.rtu_read(1, wait=0.3):
        raise AssertionError('malformed request reached the serial line')


@case
def close_last_connection_mid_request(g):
    # 874ce63: closing the only connection must not crash the gateway
    c = g.client()
    c.sendall(mbap(8, 1, bytes.fromhex('03 0000 0001')))
    expect('RTU request', g.rtu_read(8), bytes.fromhex('01 03 0000 0001') + crc16(bytes.fromhex('01 03 0000 0001')))
    c.close()
    time.sleep(0.4)
    c2 = g.client()
    resp = transact(g, c2, 9, 1, bytes.fromhex('03 0000 0001'), bytes.fromhex('03 02 abcd'))
    expect('TCP response after reconnect', resp, mbap(9, 1, bytes.fromhex('03 02 abcd')))


def local_echo(g):
    c = g.client()
    resp = transact(g, c, 10, 1, bytes.fromhex('03 0000 0002'), bytes.fromhex('03 04 0102 0304'), echo=True)
    expect('TCP response', resp, mbap(10, 1, bytes.fromhex('03 04 0102 0304')))


def run(fn, *extra):
    try:
        g = Gateway(*extra)
    except Exception as e:  # noqa: BLE001
        print(f'FAIL {fn.__name__}: {e}')
        return
    try:
        fn(g)
        if g.proc.poll() is not None:
            raise AssertionError(f'gateway exited (rc {g.proc.returncode})')
        print(f'PASS {fn.__name__}')
    except Exception as e:  # noqa: BLE001
        print(f'FAIL {fn.__name__}: {e}')
    finally:
        g.close()


for fn in CASES:
    run(fn, '-N', '0')
run(local_echo, '-N', '0', '-e')
