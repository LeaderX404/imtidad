# SPDX-License-Identifier: Apache-2.0
"""Fail-closed IMTIDAD-0001 registry verifier (draft, host GnuPG adapter).

Trust roots and the rollback checkpoint MUST come from the caller through an
independently trusted channel. This adapter never discovers keys or downloads
registry data. The Burhan parser remains independent of this host adapter.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType
from typing import Mapping
import argparse
import hmac
import json
import os
import re
import stat
import subprocess
import tempfile


class RegistrySignatureError(ValueError):
    """No usable registry: authenticity, integrity, schema or freshness failed."""


_A = ((1568, 1599), (1601, 1610), (1646, 1647), (1649, 1652),
      (1657, 1747), (1749, 1749), (1765, 1766), (1774, 1775),
      (1786, 1788), (1791, 1791), (1872, 1919), (2160, 2183),
      (2185, 2191), (2208, 2249), (65139, 65139), (69314, 69319))
_FPR = re.compile(r'(?:[0-9A-F]{40}|[0-9A-F]{64})\Z')
_HASH = re.compile(r'[0-9a-f]{64}\Z')
_LATIN = re.compile(r'[a-z][a-z0-9_-]{0,31}\Z')
_MIME = re.compile(r'[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\Z')
_MAX_SEQUENCE = 2**63 - 1
_LIMITS = {'registry.json': 2**20, 'registry.json.sig': 2**16,
           'registry.sha256': 80, 'registry.sha256.sig': 2**16}


def _letter(c: str) -> bool:
    n = ord(c)
    return any(lo <= n <= hi for lo, hi in _A)


def canonical_extension(value: object) -> bool:
    # Every A and allowed follower is NFC-stable, and no follower is a combining
    # mark. Registry keys must already be canonical; never normalize a key here.
    return (isinstance(value, str) and 1 <= len(value) <= 32 and _letter(value[0])
            and all(_letter(c) or c in '0123456789٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹_-'
                    for c in value[1:]))


@dataclass(frozen=True)
class TrustPolicy:
    primary_fingerprint: str
    minimum_sequence: int
    checkpoint_sha256: str | None = None

    def __post_init__(self):
        if (not isinstance(self.primary_fingerprint, str)
                or not _FPR.fullmatch(self.primary_fingerprint.upper())
                or type(self.minimum_sequence) is not int
                or not 1 <= self.minimum_sequence <= _MAX_SEQUENCE
                or (self.checkpoint_sha256 is not None and
                    (not isinstance(self.checkpoint_sha256, str) or
                     not _HASH.fullmatch(self.checkpoint_sha256)))):
            raise RegistrySignatureError('invalid independently trusted policy')
        object.__setattr__(self, 'primary_fingerprint', self.primary_fingerprint.upper())


@dataclass(frozen=True)
class Entry:
    extension: str
    latin: str
    mime: str | None
    mime_status: str
    source: str
    since: int
    aliases: tuple[str, ...]


@dataclass(frozen=True)
class VerifiedRegistry:
    sequence: int
    sha256: str
    signer: str
    data_signing_key: str
    checksum_signing_key: str
    entries: Mapping[str, Entry]

    def lookup(self, canonical: str) -> Entry | None:
        """None means unknown, not false. Never invent a MIME or open a file."""
        if not canonical_extension(canonical):
            raise ValueError('lookup requires a canonical extension')
        return self.entries.get(canonical)

    def next_policy(self) -> TrustPolicy:
        """Caller must atomically persist this in independently protected storage."""
        return TrustPolicy(self.signer, self.sequence, self.sha256)


def _read(path: Path, limit: int) -> bytes:
    # No special files, bounded resource consumption; copy once, then verify
    # and parse the same immutable bytes in a private directory.
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise RegistrySignatureError('registry input must be a regular file')
        raw = stream.read(limit + 1)
    if not raw or len(raw) > limit:
        raise RegistrySignatureError('missing or oversized registry input')
    return raw


def _signature(root: Path, name: str, fingerprint: str) -> str:
    command = ['gpg', '--no-options', '--homedir', str(root), '--batch', '--no-tty',
               '--no-default-keyring', '--keyring', str(root / 'trusted.gpg'),
               '--no-auto-key-retrieve', '--no-auto-key-import', '--no-auto-check-trustdb',
               '--require-cross-certification', '--trust-model', 'always',
               '--status-fd', '1', '--verify', str(root / (name + '.sig')), str(root / name)]
    try:
        result = subprocess.run(command, capture_output=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RegistrySignatureError('GnuPG unavailable or timed out') from exc
    lines = [line.split() for line in result.stdout.decode('ascii', 'replace').splitlines()
             if line.startswith('[GNUPG:] ')]
    valid = [line for line in lines if len(line) == 12 and line[1] == 'VALIDSIG']
    bad = {'BADSIG', 'ERRSIG', 'NO_PUBKEY', 'EXPSIG', 'EXPKEYSIG', 'REVKEYSIG',
           'KEYEXPIRED', 'SIGEXPIRED', 'KEYREVOKED', 'FAILURE', 'ERROR', 'NODATA'}
    if (result.returncode or len(valid) != 1 or
            any(len(line) > 1 and line[1] in bad for line in lines)):
        raise RegistrySignatureError('missing or invalid signature: ' + name)
    sig = valid[0]
    # Full primary fingerprint, strong digest, binary-document signature.
    # A text-mode signature can canonicalize line endings, so reject it.
    if (sig[11] != fingerprint or not _FPR.fullmatch(sig[2]) or
            sig[9] not in {'8', '9', '10'} or sig[10] != '00'):
        raise RegistrySignatureError('signature does not satisfy pinned policy: ' + name)
    return sig[2]


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RegistrySignatureError('duplicate JSON member')
        result[key] = value
    return result


def _invalid_constant(value):
    raise RegistrySignatureError('non-JSON number')


def _decode(raw: bytes, policy: TrustPolicy, digest: str, signer_data: str,
            signer_sum: str) -> VerifiedRegistry:
    try:
        obj = json.loads(raw.decode('utf-8', 'strict'), object_pairs_hook=_unique,
                         parse_constant=_invalid_constant)
        if (type(obj) is not dict or set(obj) != {'schema_version', 'spec', 'unicode', 'sequence', 'entries'}
                or type(obj['schema_version']) is not int or obj['schema_version'] != 1
                or obj['spec'] != 'IMTIDAD-0001' or obj['unicode'] != '17.0.0'
                or type(obj['sequence']) is not int or not 1 <= obj['sequence'] <= _MAX_SEQUENCE
                or type(obj['entries']) is not list or not 1 <= len(obj['entries']) <= 10000):
            raise RegistrySignatureError('unsupported registry schema or profile')
        seq = obj['sequence']
        if seq < policy.minimum_sequence or (seq == policy.minimum_sequence and
                policy.checkpoint_sha256 is not None and not hmac.compare_digest(digest, policy.checkpoint_sha256)):
            raise RegistrySignatureError('rollback or equivocation against checkpoint')
        entries = {}
        for item in obj['entries']:
            if (type(item) is not dict or set(item) != {'extension', 'latin', 'mime', 'mime_status', 'source', 'since', 'aliases'}
                    or not canonical_extension(item['extension'])
                    or not isinstance(item['latin'], str) or not _LATIN.fullmatch(item['latin'])
                    or type(item['since']) is not int or not 1 <= item['since'] <= seq
                    or type(item['aliases']) is not list or len(item['aliases']) > 32
                    or not all(canonical_extension(x) for x in item['aliases'])):
                raise RegistrySignatureError('malformed registry entry')
            mime, status, source = item['mime'], item['mime_status'], item['source']
            if not isinstance(source, str) or not 1 <= len(source) <= 512 or not source.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in source):
                raise RegistrySignatureError('missing or unsafe source statement')
            if status == 'registered':
                if not isinstance(mime, str) or not _MIME.fullmatch(mime) or source != 'https://www.iana.org/assignments/media-types/' + mime:
                    raise RegistrySignatureError('registered MIME requires IANA reference')
            elif status == 'unregistered':
                if mime is not None:
                    raise RegistrySignatureError('unregistered entry cannot assert MIME')
            else:
                raise RegistrySignatureError('unknown MIME evidence state')
            entry = Entry(item['extension'], item['latin'], mime, status, source, item['since'], tuple(item['aliases']))
            for key in (entry.extension, *entry.aliases):
                if key in entries:
                    raise RegistrySignatureError('duplicate or conflicting canonical key/alias')
                entries[key] = entry
        return VerifiedRegistry(seq, digest, policy.primary_fingerprint, signer_data,
                                signer_sum, MappingProxyType(entries))
    except (UnicodeError, ValueError, RecursionError, TypeError) as exc:
        if isinstance(exc, RegistrySignatureError):
            raise
        raise RegistrySignatureError('invalid registry JSON') from exc


def load(directory: str | Path, *, keyring: str | Path, policy: TrustPolicy) -> VerifiedRegistry:
    if not isinstance(policy, TrustPolicy):
        raise RegistrySignatureError('independently trusted policy required')
    try:
        source = Path(directory)
        snapshot = {name: _read(source / name, size) for name, size in _LIMITS.items()}
        trusted = _read(Path(keyring), 2**20)  # binary exported OpenPGP public keys, not a private key
        with tempfile.TemporaryDirectory(prefix='imtidad-verify-') as tmp:
            root = Path(tmp)
            for name, raw in snapshot.items():
                (root / name).write_bytes(raw)
            (root / 'trusted.gpg').write_bytes(trusted)
            data_signer = _signature(root, 'registry.json', policy.primary_fingerprint)
            sum_signer = _signature(root, 'registry.sha256', policy.primary_fingerprint)
        digest = sha256(snapshot['registry.json']).hexdigest()
        if not hmac.compare_digest(snapshot['registry.sha256'], (digest + '  registry.json\n').encode('ascii')):
            raise RegistrySignatureError('SHA-256 mismatch')
        return _decode(snapshot['registry.json'], policy, digest, data_signer, sum_signer)
    except OSError as exc:
        raise RegistrySignatureError('registry bundle or trusted keyring unavailable') from exc


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description='Verify a detached-signature Imtidad registry; no network access')
    cli.add_argument('directory')
    cli.add_argument('--keyring', required=True)
    cli.add_argument('--fingerprint', required=True)
    cli.add_argument('--minimum-sequence', type=int, required=True)
    cli.add_argument('--checkpoint-sha256')
    args = cli.parse_args()
    try:
        registry = load(args.directory, keyring=args.keyring,
                        policy=TrustPolicy(args.fingerprint, args.minimum_sequence, args.checkpoint_sha256))
    except RegistrySignatureError as exc:
        cli.exit(1, f'RegistrySignatureError: {exc}\n')
    print(json.dumps({'status': 'verified', 'sequence': registry.sequence,
                      'sha256': registry.sha256, 'signer': registry.signer,
                      'data_signing_key': registry.data_signing_key,
                      'checksum_signing_key': registry.checksum_signing_key,
                      'keys': len(registry.entries)}, ensure_ascii=False))
