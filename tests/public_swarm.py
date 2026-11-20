"""Observe a single-file public v1 torrent for 90 seconds per Windows client. Uses Python 3 stdlib."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET


def value_end(data, start):
    marker = data[start:start + 1]
    if marker in (b'l', b'd'):
        pos = start + 1
        while data[pos:pos + 1] != b'e':
            pos = value_end(data, pos)
        return pos + 1
    if marker == b'i':
        return data.index(b'e', start) + 1
    colon = data.index(b':', start)
    return colon + 1 + int(data[start:colon])


def dictionary_fields(data):
    assert data.startswith(b'd') and value_end(data, 0) == len(data)
    fields = {}
    pos = 1
    while data[pos:pos + 1] != b'e':
        key_end = value_end(data, pos)
        end = value_end(data, key_end)
        key = data[data.index(b':', pos) + 1:key_end]
        fields[key] = data[key_end:end]
        pos = end
    return fields


def peer_only_torrent(path, additional_trackers=()):
    fields = dictionary_fields(path.read_bytes())
    fields.pop(b'url-list', None)
    fields.pop(b'httpseeds', None)
    def bstring(raw):
        return str(len(raw)).encode() + b':' + raw

    if additional_trackers:
        tiers = fields.get(b'announce-list', b'le')[:-1]
        if tiers == b'l' and b'announce' in fields:
            tiers += b'l' + fields[b'announce'] + b'e'
        for url in dict.fromkeys(additional_trackers):
            tiers += b'l' + bstring(url.encode()) + b'e'
        fields[b'announce-list'] = tiers + b'e'
    return b'd' + b''.join(bstring(k) + fields[k] for k in sorted(fields)) + b'e'


def ephemeral_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def recheck_payload(torrent, dest, suffix):
    info = dictionary_fields(torrent.read_bytes())[b'info']
    fields = dictionary_fields(info)
    if b'length' not in fields or b'pieces' not in fields or fields.get(b'private') == b'i1e':
        raise ValueError('expected a public single-file v1 torrent')
    size = int(fields[b'length'][1:-1])
    piece_size = int(fields[b'piece length'][1:-1])
    hashes = fields[b'pieces'].split(b':', 1)[1]
    assert len(hashes) == 20 * ((size + piece_size - 1) // piece_size)
    name = fields[b'name'].split(b':', 1)[1].decode('utf-8')
    if Path(name).name != name or name in ('', '.', '..'):
        raise ValueError('invalid single-file name')
    paths = [p for p in (dest / name, dest / (name + suffix)) if p.is_file()]
    verified = pieces = zero_bytes = 0
    if paths:
        path, = paths
        with path.open('rb') as data:
            for index in range(len(hashes) // 20):
                length = min(piece_size, size - index * piece_size)
                block = data.read(length)
                if len(block) < length:
                    break
                if hashlib.sha1(block).digest() == hashes[20 * index:20 * (index + 1)]:
                    verified += length
                    pieces += 1
                    if block.count(0) == length:
                        zero_bytes += length
    return hashlib.sha1(info).hexdigest(), pieces, verified, zero_bytes


def measure_bitcomet(torrent, root, unlimited_download):
    profile = root / 'profile'
    dest = root / 'files'
    profile.mkdir(parents=True)
    dest.mkdir()
    config = ET.Element('BitComet')
    settings = ET.SubElement(config, 'Settings')
    for key, value in {
            'DefaultDownloadPath': dest, 'GlobalMaxDownloadRate': 0 if unlimited_download else 256,
            'GlobalMaxUploadRate': 64, 'EnableDHT': 'true', 'bittorrent.enable_lsd': 'false',
            'EnableAddTrackerList': 'false', 'bittorrent.add_bitcomet_tracker': 'false',
            'EnablePersistentSeeding': 'false', 'EnableUPnP': 'false',
    }.items():
        ET.SubElement(settings, key).text = str(value)
    ET.ElementTree(config).write(profile / 'BitComet.xml', encoding='utf-8', xml_declaration=True)
    cmd = [os.environ['TYPEBIT_BITCOMET'], '--runtime_test', '--non_singleton', '--tray',
           '--silent', '--profile', str(profile), '--file', str(torrent)]
    start = time.monotonic()
    with subprocess.Popen(cmd) as proc:
        try:
            proc.wait(timeout=max(0, start + 90 - time.monotonic()))
            raise RuntimeError(f'BitComet exited early with status {proc.returncode}')
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(10)

    # A preallocated file or an old XML checkpoint can overstate or understate progress.
    # Count only complete pieces read back from the payload after the process exits.
    task, = (profile / 'torrents').glob('*.xml')
    state = ET.parse(task)
    record = state.find('TorrentInfo')
    digest, pieces, verified, zero_bytes = recheck_payload(torrent, dest, '.bc!')
    assert record is not None and record.get('InfoHashHex', '').lower() == digest
    trackers = [t.text for t in state.findall('TrackerList/Tracker')
                if t.text and t.text.startswith(('http://', 'https://', 'udp://'))]
    print(f'BitComet hash={digest} disk_rechecked_pieces={pieces} disk_rechecked_bytes={verified} '
          f'bytes_in_matched_nonzero_pieces={verified - zero_bytes} '
          f'checkpoint_download_bytes={record.get("DownloadBytes")} '
          f'checkpoint_webseed_bytes={record.get("WebseedDownload")} '
          f'checkpoint_p2sp_bytes={record.get("P2spDownload")} '
          f'checkpoint_tracker_urls={len(trackers)}', flush=True)


def measure(name, torrent, root, unlimited_download):
    rpc = ephemeral_port()
    base = f'http://127.0.0.1:{rpc}'
    profile = root / 'profile'
    dest = root / 'files'
    profile.mkdir(parents=True)
    dest.mkdir()
    tr = name == 'Transmission'
    sid = None

    def request(path, body=None, headers=None):
        req = urllib.request.Request(base + path, data=body, headers=headers or {})
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.read()

    def rpc_call(method, args):
        nonlocal sid
        body = json.dumps(dict(method=method, arguments=args)).encode()
        try:
            result = request('/transmission/rpc', body, {'X-Transmission-Session-Id': sid or ''})
        except urllib.error.HTTPError as error:
            if error.code != 409:
                raise
            sid = error.headers['X-Transmission-Session-Id']
            result = request('/transmission/rpc', body, {'X-Transmission-Session-Id': sid})
        msg = json.loads(result)
        assert msg['result'] == 'success', msg['result']
        return msg['arguments']

    if tr:
        settings = {'rpc-bind-address': '127.0.0.1', 'rpc-port': rpc,
                    'rpc-enabled': True, 'rpc-authentication-required': False,
                    'lpd-enabled': False, 'port-forwarding-enabled': False,
                    'peer-port-random-on-start': True, 'preallocation': 0}
        (profile / 'settings.json').write_text(json.dumps(settings))
        cmd = [os.environ['TYPEBIT_TRANSMISSION'], '--foreground', '--config-dir', str(profile)]
    else:
        config = profile / 'qBittorrent' / 'config'
        config.mkdir(parents=True)
        salt = os.urandom(16)
        digest = hashlib.pbkdf2_hmac('sha512', os.urandom(32), salt, 100000)
        credential = base64.b64encode(salt).decode() + ':' + base64.b64encode(digest).decode()
        (config / 'qBittorrent.ini').write_text(
            '[BitTorrent]\nSession\\LSDEnabled=false\nSession\\UseRandomPort=true\n'
            '[Network]\nPortForwardingEnabled=false\n[Preferences]\nWebUI\\Enabled=true\n'
            'WebUI\\Address=127.0.0.1\nWebUI\\LocalHostAuth=false\nGeneral\\CheckForUpdates=false\n'
            f'WebUI\\Password_PBKDF2="@ByteArray({credential})"\n')
        cmd = [os.environ['TYPEBIT_QBITTORRENT'], f'--profile={profile}', f'--webui-port={rpc}',
               '--confirm-legal-notice', '--no-splash', '--skip-dialog']

    with subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
        try:
            ready_by = time.monotonic() + 30
            while True:
                try:
                    if tr:
                        rpc_call('session-get', {})
                    else:
                        request('/api/v2/app/version')
                    break
                except (OSError, urllib.error.URLError):
                    if proc.poll() is not None or time.monotonic() >= ready_by:
                        raise
                    time.sleep(.2)
            if tr:
                rpc_call('session-set', {'speed-limit-down-enabled': not unlimited_download, 'speed-limit-down': 256,
                                         'speed-limit-up-enabled': True, 'speed-limit-up': 64,
                                         'dht-enabled': True, 'pex-enabled': True})
                rpc_call('torrent-add', {'download-dir': str(dest),
                                         'metainfo': base64.b64encode(torrent.read_bytes()).decode()})
            else:
                prefs = dict(dht=True, pex=True, lsd=False)
                request('/api/v2/app/setPreferences', urllib.parse.urlencode({'json': json.dumps(prefs)}).encode())
                request('/api/v2/transfer/setDownloadLimit', b'limit=0' if unlimited_download else b'limit=262144')
                request('/api/v2/transfer/setUploadLimit', b'limit=65536')
                boundary = 'TypeBitTorrentUpload'
                body = (f'--{boundary}\r\nContent-Disposition: form-data; name="savepath"\r\n\r\n{dest}\r\n'
                        f'--{boundary}\r\nContent-Disposition: form-data; name="torrents"; filename="swarm.torrent"\r\n'
                        'Content-Type: application/x-bittorrent\r\n\r\n').encode() + torrent.read_bytes() + f'\r\n--{boundary}--\r\n'.encode()
                assert request('/api/v2/torrents/add', body, {'Content-Type': f'multipart/form-data; boundary={boundary}'}).strip() == b'Ok.'
            start = time.monotonic()
            seen = set()
            downloaded = 0
            first = None
            for second in range(1, 91):
                time.sleep(max(0, start + second - time.monotonic()))
                if tr:
                    item, = rpc_call('torrent-get', {'fields': ['peers', 'downloadedEver', 'hashString']})['torrents']
                    seen.update((p['address'], p['port']) for p in item['peers'])
                    downloaded = item['downloadedEver']
                    hash_hex = item['hashString']
                else:
                    item, = json.loads(request('/api/v2/torrents/info'))
                    hash_hex = item['hash']
                    seen.update(json.loads(request('/api/v2/sync/torrentPeers?hash=' + hash_hex))['peers'])
                    downloaded = item['downloaded']
                if seen and first is None:
                    first = round(time.monotonic() - start, 2)
            print(f'{name} hash={hash_hex} sampled_endpoints={len(seen)} first_sample_s={first} downloaded_bytes={downloaded}', flush=True)
            if tr:
                item, = rpc_call('torrent-get', {'fields': ['trackerStats']})['torrents']
                trackers = item['trackerStats']
                successful = sum(t['hasAnnounced'] and t['lastAnnounceSucceeded'] for t in trackers)
            else:
                trackers = [t for t in json.loads(request('/api/v2/torrents/trackers?hash=' + hash_hex))
                            if t['url'].startswith(('http://', 'https://', 'udp://'))]
                successful = sum(t['status'] == 2 for t in trackers)
            print(f'{name} configured_trackers={len(trackers)} trackers_reporting_success={successful}', flush=True)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(10)
    disk_hash, pieces, verified, zero_bytes = recheck_payload(torrent, dest, '.part' if tr else '.!qB')
    assert disk_hash == hash_hex.lower()
    print(f'{name} disk_rechecked_pieces={pieces} disk_rechecked_bytes={verified} '
          f'bytes_in_matched_nonzero_pieces={verified - zero_bytes}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tracker', action='append', default=[], help='append a public announce URL as its own tier (repeatable)')
    parser.add_argument('--unlimited-download', action='store_true', help='remove the download cap for each selected client')
    parser.add_argument('--client', choices=('TypeBit', 'qBittorrent', 'Transmission', 'BitComet'),
                        help='run one client (default: TypeBit, qBittorrent, then Transmission)')
    parser.add_argument('--typebit-default-trackers', action='store_true',
                        help='include TypeBit’s built-in public trackers in its window')
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='typebit-public-') as tmp:
        root = Path(tmp)
        torrent = root / 'swarm.torrent'
        torrent.write_bytes(peer_only_torrent(Path(os.environ['TYPEBIT_PUBLIC_TORRENT']), options.tracker))
        clients = [options.client] if options.client else ['TypeBit', 'qBittorrent', 'Transmission']
        for name in clients:
            if name == 'TypeBit':
                subprocess.run(['cargo', 'test', '--locked', '--release', '--features', 'std', '--lib',
                                'observe_public_swarm', '--', '--ignored', '--nocapture'], check=True,
                               env={**os.environ, 'TYPEBIT_PUBLIC_TORRENT': str(torrent),
                                    'TYPEBIT_PUBLIC_DEFAULT_TRACKERS': str(int(options.typebit_default_trackers)),
                                    'TYPEBIT_PUBLIC_UNLIMITED_DOWNLOAD': str(int(options.unlimited_download))})
            elif name == 'BitComet':
                measure_bitcomet(torrent, root / name, options.unlimited_download)
            else:
                measure(name, torrent, root / name, options.unlimited_download)
