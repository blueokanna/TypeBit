"""Measure IPv4 UDP mapping and filtering against a public RFC 5780 STUN service."""

import argparse
import ipaddress
import os
import socket
import struct
import time


COOKIE = 0x2112A442


def endpoint(value, xor=False):
    if len(value) == 8 and value[:2] == b'\x00\x01':
        port, ip = struct.unpack('!HI', value[2:])
        return str(ipaddress.IPv4Address(ip ^ (COOKIE if xor else 0))), port ^ (COOKIE >> 16 if xor else 0)


def binding(sock, dest, expected, change=0):
    tx = os.urandom(12)
    attrs = struct.pack('!HHI', 3, 4, change) if change else b''
    packet = struct.pack('!HHI12s', 1, len(attrs), COOKIE, tx) + attrs
    for attempt in range(3):
        sock.sendto(packet, dest)
        deadline = time.monotonic() + 0.5 * 2 ** attempt
        while (remaining := deadline - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                raw, src = sock.recvfrom(2048)
            except (TimeoutError, ConnectionResetError):
                break
            if src != expected or len(raw) < 20:
                continue
            kind, size, cookie, tid = struct.unpack_from('!HHI12s', raw)
            if (kind, size, cookie, tid) != (0x0101, len(raw) - 20, COOKIE, tx):
                continue
            fields = {}
            offset = 20
            while offset + 4 <= len(raw):
                tag, length = struct.unpack_from('!HH', raw, offset)
                fields[tag] = raw[offset + 4:offset + 4 + length]
                offset += 4 + ((length + 3) & ~3)
            mapped = endpoint(fields.get(0x0020, b''), xor=True) or endpoint(fields.get(1, b''))
            if offset == len(raw) and mapped:
                return mapped, endpoint(fields.get(0x802C, b''))
    return None, None


def observe(primary):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        mapped, other = binding(sock, primary, primary)
        if not mapped:
            return 'no baseline reply', 'unmeasured'
        if (not other or not ipaddress.IPv4Address(other[0]).is_global or
                not other[1] or other[0] == primary[0] or other[1] == primary[1]):
            return 'no usable OTHER-ADDRESS', 'unmeasured'
        # Run filtering first, before the socket sends anything to an alternate address.
        changed, _ = binding(sock, primary, other, change=6)
        if changed:
            filtering = 'reply received from alternate IP and port'
        else:
            changed, _ = binding(sock, primary, (primary[0], other[1]), change=2)
            filtering = 'reply received from alternate port only' if changed else 'no changed-source reply'
        alternate_ip = (other[0], primary[1])
        second, _ = binding(sock, alternate_ip, alternate_ip)
        if second is None:
            mapping = 'no reply from alternate IP'
        elif second == mapped:
            mapping = 'endpoint-independent across tested IPs'
        else:
            third, _ = binding(sock, other, other)
            if third is None:
                mapping = 'mapping changed with IP; alternate port unmeasured'
            elif second == third:
                mapping = 'address-dependent'
            else:
                mapping = 'address-and-port-dependent'
        return mapping, filtering


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', default='stun.miwifi.com')
    parser.add_argument('--port', type=int, default=3478)
    parser.add_argument('--rounds', type=int, default=3)
    args = parser.parse_args()
    dest = socket.getaddrinfo(args.server, args.port, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
    for run in range(1, args.rounds + 1):
        mapping, filtering = observe(dest)
        print(f'round={run} server={args.server}:{args.port} mapping="{mapping}" filtering="{filtering}"', flush=True)
