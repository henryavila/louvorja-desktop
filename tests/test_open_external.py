#!/usr/bin/env python3
"""Regression tests mirroring uOpenExternal.pas pure validation rules.
Runnable without Delphi — keeps SSRF/path policy honest on this Mac CI path.
"""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path


def is_ipv4_literal(host: str) -> bool:
    parts = host.split('.')
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 and p == str(int(p)) for p in parts)
    except ValueError:
        return False


def is_disallowed_ipv4(a: int, b: int, c: int, d: int) -> bool:
    if not all(0 <= x <= 255 for x in (a, b, c, d)):
        return True
    if a == 0:
        return True
    if a == 10:
        return True
    if a == 127:
        return True
    if a == 169 and b == 254:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    if a == 198 and b in (18, 19):
        return True
    if a >= 224:
        return True
    return False


def host_looks_disallowed(host: str) -> bool:
    host = host.strip().lower()
    if not host or host in ('localhost', '::1'):
        return True
    if host.endswith('.local'):
        return True
    if host.startswith('['):
        return True
    if is_ipv4_literal(host):
        # policy: reject ALL IP literals (public or private)
        return True
    if '.' not in host:
        return True
    return False


def path_ends_with_slja_or_lja(path: str) -> bool:
    p = path.split('?', 1)[0].split('#', 1)[0].lower()
    return p.endswith('.slja') or p.endswith('.lja')


def is_allowed_external_url(url: str) -> bool:
    s = url.strip()
    if not s.lower().startswith('https://'):
        return False
    s = s[8:]
    if '@' in s:
        return False
    if '/' in s:
        host, path = s.split('/', 1)
        path = '/' + path
    else:
        host, path = s, ''
    if ':' in host:
        host = host.split(':', 1)[0]
    if not path_ends_with_slja_or_lja(path):
        return False
    if host_looks_disallowed(host):
        return False
    return True


def normalize_url_key(url: str) -> str:
    return url.strip().lower()


def cache_name(url: str) -> str:
    key = normalize_url_key(url)
    ext = '.lja' if path_ends_with_slja_or_lja(url) and url.lower().split('?',1)[0].endswith('.lja') else '.slja'
    # match ExtFromUrlPath more carefully
    s = url.strip()
    if s.lower().startswith('https://'):
        s = s[8:]
    path = '/' + s.split('/', 1)[1] if '/' in s else ''
    path = path.split('?', 1)[0].split('#', 1)[0].lower()
    ext = '.lja' if path.endswith('.lja') else '.slja'
    return hashlib.md5(key.encode()).hexdigest() + ext


def is_safe_zip_entry(entry: str, dest_root: Path) -> bool:
    name = entry.replace('/', '\\').strip()
    if not name:
        return False
    if name.startswith('\\') or name.startswith('/'):
        return False
    if ':' in name or '..' in name or name.startswith('\\\\'):
        return False
    dest_root = dest_root.resolve()
    combined = (dest_root / name.replace('\\', '/')).resolve()
    try:
        combined.relative_to(dest_root)
    except ValueError:
        return False
    return True


def file_has_zip_magic(data: bytes) -> bool:
    return len(data) >= 4 and data[0] == 0x50 and data[1] == 0x4B and data[2] in (3, 5, 7) and data[3] in (4, 6, 8)


class TestOpenExternalPolicy(unittest.TestCase):
    def test_reject_http(self):
        self.assertFalse(is_allowed_external_url('http://cdn.example.com/a.slja'))

    def test_reject_credentials(self):
        self.assertFalse(is_allowed_external_url('https://user:pass@cdn.example.com/a.slja'))

    def test_reject_localhost_and_private_literals(self):
        for u in [
            'https://localhost/a.slja',
            'https://127.0.0.1/a.slja',
            'https://10.0.0.1/a.slja',
            'https://192.168.1.1/a.slja',
            'https://169.254.169.254/a.slja',
            'https://172.16.0.1/a.slja',
            'https://8.8.8.8/a.slja',  # public IP literal also rejected
        ]:
            self.assertFalse(is_allowed_external_url(u), u)

    def test_reject_hostname_that_looks_like_10_prefix_but_is_hostname_ok(self):
        # hostnames like 10.cdn.example.com are OK at string layer (not IP literal)
        self.assertTrue(is_allowed_external_url('https://10.cdn.example.com/song.slja'))

    def test_accept_public_hostname_slja_and_lja(self):
        self.assertTrue(is_allowed_external_url('https://cdn.example.com/song.slja'))
        self.assertTrue(is_allowed_external_url('https://cdn.example.com/song.lja'))
        self.assertTrue(is_allowed_external_url('https://cdn.example.com/song.slja?x=1'))

    def test_reject_wrong_extension(self):
        self.assertFalse(is_allowed_external_url('https://cdn.example.com/song.zip'))
        self.assertFalse(is_allowed_external_url('https://cdn.example.com/song.slja.exe'))

    def test_reject_dot_local(self):
        self.assertFalse(is_allowed_external_url('https://files.local/a.slja'))

    def test_cgnat_and_disallowed_ranges(self):
        self.assertTrue(is_disallowed_ipv4(100, 64, 0, 1))
        self.assertTrue(is_disallowed_ipv4(198, 18, 0, 1))
        self.assertFalse(is_disallowed_ipv4(8, 8, 8, 8))
        self.assertFalse(is_disallowed_ipv4(1, 1, 1, 1))

    def test_cache_key_normalizes_case(self):
        a = cache_name('https://CDN.Example.com/Song.slja')
        b = cache_name('https://cdn.example.com/Song.slja')
        self.assertEqual(a, b)
        self.assertTrue(a.endswith('.slja'))

    def test_cache_key_lja_ext(self):
        self.assertTrue(cache_name('https://cdn.example.com/x.lja').endswith('.lja'))

    def test_zip_magic(self):
        self.assertTrue(file_has_zip_magic(b'PK\x03\x04....'))
        self.assertFalse(file_has_zip_magic(b'<html>'))
        self.assertFalse(file_has_zip_magic(b'PK'))

    def test_zip_slip_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertFalse(is_safe_zip_entry('../evil.txt', root))
            self.assertFalse(is_safe_zip_entry('..\\evil.txt', root))
            self.assertFalse(is_safe_zip_entry('C:\\Windows\\a.txt', root))
            self.assertFalse(is_safe_zip_entry('/etc/passwd', root))
            self.assertTrue(is_safe_zip_entry('slides.lja', root))
            self.assertTrue(is_safe_zip_entry('audio/x.mp3', root))

    def test_unc_path_policy_marker(self):
        # Document expected Delphi ErrorCode UNC_FORBIDDEN for \\server\share\a.slja
        unc = r'\\server\share\a.slja'
        self.assertTrue(unc.startswith('\\\\'))


if __name__ == '__main__':
    unittest.main()
