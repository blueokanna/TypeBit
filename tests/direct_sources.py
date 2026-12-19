"""Exercise HTTPS and passive FTP with curl. Uses Python, OpenSSL and Cargo."""

import contextlib
import http.server
import os
from pathlib import Path
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading


PAYLOAD = bytes(range(251)) * 2501


class Https(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', '/dir/data.bin')
            self.end_headers()
            return
        if self.path in ('/redirect-without-location', '/partial'):
            self.send_response(302 if self.path.startswith('/redirect') else 206)
            self.end_headers()
            return
        if self.path not in ('/dir/data.bin', '/oversized'):
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(len(PAYLOAD)))
        self.end_headers()
        try:
            self.wfile.write(PAYLOAD)
        except (BrokenPipeError, ConnectionResetError):
            # Only the one-byte limit case deliberately stops curl mid-body.
            if self.path != '/oversized':
                raise
            self.log_message('client cancelled the oversized response')


class Ftp(socketserver.StreamRequestHandler):
    def reply(self, line):
        self.wfile.write((line + '\r\n').encode('ascii'))

    def handle(self):
        self.reply('220 TypeBit transfer fixture')
        with contextlib.ExitStack() as stack:
            passive = None
            while line := self.rfile.readline(4096):
                command, _, arg = line.decode('ascii').strip().partition(' ')
                if command == 'USER': self.reply('331 Password required')
                elif command == 'PASS': self.reply('230 Logged in')
                elif command == 'PWD': self.reply('257 "/"')
                elif command == 'CWD' and arg == 'dir': self.reply('250 Directory changed')
                elif command == 'TYPE' and arg == 'I': self.reply('200 Binary mode')
                elif command == 'SIZE': self.reply(f'213 {len(PAYLOAD)}')
                elif command == 'EPSV':
                    passive = stack.enter_context(socket.create_server(('127.0.0.1', 0)))
                    passive.settimeout(5)
                    self.reply(f'229 Entering Extended Passive Mode (|||{passive.getsockname()[1]}|)')
                elif command == 'RETR' and arg == 'data.bin' and passive is not None:
                    self.reply('150 Opening data connection')
                    with passive.accept()[0] as conn: conn.sendall(PAYLOAD)
                    self.reply('226 Transfer complete')
                elif command == 'QUIT':
                    self.reply('221 Goodbye')
                    return
                else: self.reply('502 Unsupported command')


def main():
    curl = os.environ.get('TYPEBIT_CURL') or shutil.which('curl')
    openssl = os.environ.get('TYPEBIT_OPENSSL') or shutil.which('openssl')
    if not curl or not openssl:
        raise SystemExit('Set TYPEBIT_CURL and TYPEBIT_OPENSSL to the installed executables.')
    with tempfile.TemporaryDirectory(prefix='typebit-tls-') as tmp, contextlib.ExitStack() as stack:
        cert, key = Path(tmp) / 'cert.pem', Path(tmp) / 'key.pem'
        config = Path(tmp) / 'openssl.cnf'
        config.write_text('[req]\ndistinguished_name = dn\n[dn]\n', encoding='ascii')
        subprocess.run([openssl, 'req', '-config', str(config), '-x509', '-newkey', 'rsa:2048', '-noenc', '-days', '1',
                        '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
                        '-out', str(cert), '-keyout', str(key)], check=True, stderr=subprocess.PIPE)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        https = stack.enter_context(http.server.ThreadingHTTPServer(('127.0.0.1', 0), Https))
        https.socket = tls.wrap_socket(https.socket, server_side=True)
        ftp = stack.enter_context(socketserver.ThreadingTCPServer(('127.0.0.1', 0), Ftp))
        for server in (https, ftp):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        env = dict(os.environ, TYPEBIT_CURL=str(Path(curl).resolve()), CURL_CA_BUNDLE=str(cert),
                   TYPEBIT_HTTPS=f'https://127.0.0.1:{https.server_port}/dir/data.bin',
                   TYPEBIT_FTP=f'ftp://127.0.0.1:{ftp.server_address[1]}/dir/data.bin', NO_PROXY='127.0.0.1')
        subprocess.run(['cargo', 'test', '--locked', '--features', 'std', '--test', 'transfers',
                        'direct_', '--', '--ignored', '--nocapture'], env=env, check=True)


if __name__ == '__main__':
    main()
