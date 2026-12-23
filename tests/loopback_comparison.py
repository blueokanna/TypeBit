"""Run release transfer fixtures in alternating order in two checkouts."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


CASES = {
    'tracker_to_verified_tcp_transfer': 'candidate=',
    'concurrent_large_pieces': 'assembly_and_verify_MiB=',
    'coalesced_have_frames': 'frames=',
}


def build(root):
    cmd = ['cargo', 'test', '--locked', '--release', '--features', 'std', '--lib',
           '--no-run', '--message-format=json-render-diagnostics']
    messages = subprocess.check_output(cmd, cwd=root).splitlines()
    binary, = [m['executable'] for m in map(json.loads, messages)
               if m.get('executable') and m['target']['name'] == 'typebit']
    return Path(binary).resolve(strict=True)


def windows_peak(process):
    import ctypes as c
    from ctypes import wintypes as w

    class Counters(c.Structure):
        _fields_ = [('size', w.DWORD), ('faults', w.DWORD), ('peak', c.c_size_t),
                    ('other', c.c_size_t * 7)]

    kernel = c.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    kernel.OpenProcess.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    query = kernel.K32GetProcessMemoryInfo
    query.argtypes = [w.HANDLE, c.POINTER(Counters), w.DWORD]
    handle = kernel.OpenProcess(0x0400 | 0x0010, False, process.pid)
    if not handle:
        raise c.WinError(c.get_last_error())
    try:
        counters = Counters(size=c.sizeof(Counters))
        peak = 0
        while True:
            if query(handle, c.byref(counters), counters.size):
                peak = max(peak, counters.peak)
            elif process.poll() is None:
                raise c.WinError(c.get_last_error())
            try:
                process.wait(timeout=0.01)
                return peak
            except subprocess.TimeoutExpired:
                pass
    finally:
        kernel.CloseHandle(handle)


def measure(binary, case):
    cmd = [binary, '--exact', f'engine::loopback_tests::{case}', '--ignored', '--nocapture']
    with tempfile.TemporaryFile() as out, subprocess.Popen(cmd, stdout=out) as process:
        if sys.platform == 'win32':
            peak = windows_peak(process)
        else:
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
            peak = usage.ru_maxrss * (1 if sys.platform == 'darwin' else 1024)
        out.seek(0)
        text = out.read().decode('utf-8', errors='replace')
        timing = next((line for line in text.splitlines() if line.startswith(CASES[case])), None)
        if process.returncode or not timing or not peak:
            raise RuntimeError(f'Measurement failed for {binary}\n{text}')
        return f'peak_working_set_MiB={peak / 1048576:.2f} {timing}'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path, help='path to a checkout with the same fixture')
    parser.add_argument('--pairs', type=int, default=5)
    parser.add_argument('--case', choices=CASES, default='tracker_to_verified_tcp_transfer')
    args = parser.parse_args()
    if args.pairs < 1:
        parser.error('--pairs must be positive')
    builds = {'baseline': build(args.baseline), 'current': build(Path(__file__).resolve().parents[1])}
    if builds['baseline'].samefile(builds['current']):
        parser.error('use separate build directories for the two checkouts')
    for i in range(args.pairs):
        for label in (reversed(builds) if i % 2 else builds):
            print(f'round={i + 1} build={label} {measure(builds[label], args.case)}', flush=True)


if __name__ == '__main__':
    main()
