"""Verify UnixFS, DHT discovery and reseeding on isolated Kubo nodes."""

import contextlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def start_node(stack, binary, repo, public_read=False):
    env = dict(os.environ, IPFS_PATH=str(repo))
    profile = [] if public_read else ['--profile=test']
    subprocess.run([binary, 'init', *profile], env=env, check=True, stdout=subprocess.DEVNULL)
    config_file = repo / 'config'
    cfg = json.loads(config_file.read_text(encoding='utf-8'))
    cfg['Addresses'].update(API='/ip4/127.0.0.1/tcp/0', Gateway='/ip4/127.0.0.1/tcp/0',
                            Swarm=['/ip4/127.0.0.1/tcp/0'])
    if public_read:
        cfg['Routing'] = {'Type': 'dhtclient', 'DelegatedRouters': []}
        cfg['Provide'] = {'Enabled': False}
    else:
        cfg['Bootstrap'] = []
        cfg['AutoConf'] = {'Enabled': False}
        cfg['Routing'] = {'Type': 'dht', 'LoopbackAddressesOnLanDHT': True, 'DelegatedRouters': []}
        cfg['Provide'] = {'DHT': {'SweepEnabled': False}}
    cfg['Datastore']['HashOnRead'] = True
    cfg['Discovery']['MDNS']['Enabled'] = False
    config_file.write_text(json.dumps(cfg), encoding='utf-8')
    log = stack.enter_context((repo / 'test.log').open('w+b'))
    proc = subprocess.Popen([binary, 'daemon'], env=env, stdout=log, stderr=log)

    def stop():
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=10)

    stack.callback(stop)
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline and proc.poll() is None:
        try:
            rpc = (repo / 'api').read_text().strip()
            port = int(rpc.split('/')[-1])
            with socket.create_connection(('127.0.0.1', port), timeout=1):
                pass
            break
        except (OSError, ValueError):
            time.sleep(0.1)
    else:
        raise RuntimeError((repo / 'test.log').read_text(errors='replace'))
    cli = [binary, '--api=' + rpc, '--timeout=20s']
    identity = json.loads(subprocess.check_output(cli + ['id']))
    addr = next(a for a in identity['Addresses'] if a.startswith('/ip4/127.0.0.1/tcp/'))
    return cli, f'127.0.0.1:{port}', addr, identity['ID'], stop


def main():
    binary = os.environ.get('TYPEBIT_KUBO') or shutil.which('ipfs')
    if not binary:
        raise SystemExit('Set TYPEBIT_KUBO to the path of Kubo 0.43.1 or later.')
    with tempfile.TemporaryDirectory(prefix='typebit-kubo-') as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        if '--public-read' in sys.argv[1:]:
            node = start_node(stack, binary, root / 'public', public_read=True)
            env = dict(os.environ, TYPEBIT_KUBO=str(Path(binary).resolve()), TYPEBIT_READER_RPC=node[1])
            subprocess.run(['cargo', 'test', '--locked', '--features', 'std', '--test', 'transfers',
                            'kubo_public_read', '--', '--ignored', '--nocapture'], env=env, check=True)
            return
        router, seed, reader = [start_node(stack, binary, root / n) for n in ('router', 'seed', 'reader')]
        for node in (seed, reader):
            subprocess.run(node[0] + ['swarm', 'connect', router[2]], check=True)
        env = dict(os.environ, TYPEBIT_KUBO=str(Path(binary).resolve()), TYPEBIT_SEED_RPC=seed[1],
                   TYPEBIT_READER_RPC=reader[1], TYPEBIT_SEED_ID=seed[3], TYPEBIT_KUBO_TEST_DIR=tmp)
        subprocess.run(['cargo', 'test', '--locked', '--features', 'std', '--test', 'transfers',
                        'kubo_dht_unixfs', '--', '--ignored', '--nocapture'], env=env, check=True)
        seed[4]()
        cid = (root / 'verified-cid').read_text()
        receiver = start_node(stack, binary, root / 'receiver')
        subprocess.run(receiver[0] + ['swarm', 'connect', router[2]], check=True)
        remote = subprocess.check_output(receiver[0] + ['cat', f'/ipfs/{cid}/nested/a #%.bin'])
        if remote != (root / 'tree' / 'nested' / 'a #%.bin').read_bytes():
            raise RuntimeError('repinned provider returned a different file')
        print(f'Retrieved {len(remote)} bytes from the repinned reader after stopping the original seed.')
        archive_env = dict(os.environ, IPFS_PATH=str(root / 'offline'))
        subprocess.run([binary, 'init', '--profile=test'], env=archive_env, check=True, stdout=subprocess.DEVNULL)
        subprocess.run([binary, '--offline', 'dag', 'import', str(root / 'export.car')], env=archive_env, check=True)
        archived = subprocess.check_output([binary, '--offline', 'cat', f'/ipfs/{cid}/nested/a #%.bin'], env=archive_env)
        if archived != remote:
            raise RuntimeError('CAR import did not reproduce the original DAG')


if __name__ == '__main__':
    main()
