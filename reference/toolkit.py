# SPDX-License-Identifier: Apache-2.0
"""IMTIDAD-0001 host adapters: parsing, rendering, matching, integration and
single-file reversible migration. No automatic application/OS registration.

Run as `python -m reference.toolkit --help` from the repository root.
The native Burhan core remains the logical reference. Registry dependencies
are always verified at the CLI boundary; no built-in fallback MIME map.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
import argparse
import ctypes
import hashlib
import html
import json
import os
import re
import stat
import sys
import unicodedata
import xml.etree.ElementTree as ET
from urllib.parse import quote

from .registry import VerifiedRegistry, TrustPolicy, RegistrySignatureError, canonical_extension, load

_PAIRS = {(1575,1619):1570, (1575,1620):1571, (1608,1620):1572,
          (1575,1621):1573, (1610,1620):1574, (1749,1620):1728,
          (1729,1620):1730, (1746,1620):1747}
_LATIN = re.compile(r'[a-z][a-z0-9_-]{0,31}\Z')
_HEX = re.compile(r'[0-9a-f]{64}\Z')


def _forbidden(c: str) -> bool:
    n = ord(c)
    return (n <= 31 or 127 <= n <= 159 or n in {47,92,1564,8206,8207}
            or 8232 <= n <= 8238 or 8294 <= n <= 8297 or 55296 <= n <= 57343)


def normalize(extension: str) -> str | None:
    """Restricted Unicode 17 NFC projection, exactly the Burhan profile."""
    if not isinstance(extension, str) or not 1 <= len(extension) <= 64:
        return None
    result = []
    i = 0
    while i < len(extension):
        n = ord(extension[i])
        combined = _PAIRS.get((n, ord(extension[i+1]))) if i+1 < len(extension) else None
        result.append(chr(n if combined is None else combined))
        i += 1 if combined is None else 2
    candidate = ''.join(result)
    return candidate if canonical_extension(candidate) else None


def parse(filename: str) -> dict[str, Any]:
    """Separate raw basename, raw suffix, canonical suffix, and proof state."""
    def result(status, stem, raw, canonical, index, reason):
        return dict(status=status, stem=stem, raw_suffix=raw, canonical_suffix=canonical,
                    separator_scalar_index=index, reason=reason)
    if not isinstance(filename, str) or any(map(_forbidden, filename)):
        return result('invalid_input', None, None, None, None, 'forbidden_scalar')
    dot = filename.rfind('.')
    if dot <= 0 or dot == len(filename)-1:
        return result('no_extension', filename, None, None, None, 'no_eligible_dot')
    stem, raw = filename[:dot], filename[dot+1:]
    normal = normalize(raw)
    return result('arabic_valid' if normal is not None else 'outside_profile', stem, raw,
                  normal, dot, 'profile_match' if normal is not None else 'suffix_outside_profile')


def render(filename: str, *, html_output=False) -> str:
    """Display only; never feed the result to a filesystem API."""
    if parse(filename)['status'] == 'invalid_input':
        raise ValueError('unsafe filename')
    if html_output:
        return '<bdi dir="auto">' + html.escape(filename, quote=True) + '</bdi>'
    return '\u2068' + filename + '\u2069'


def match(filename: str, pattern: str) -> bool:
    """Case-sensitive scalar glob: * zero/more, ? one; no bracket/escape syntax.
    Normalize only a whole literal valid suffix, never the stem or wildcards.
    """
    if (not isinstance(filename, str) or not isinstance(pattern, str) or
            len(filename) > 4096 or len(pattern) > 256 or not pattern or
            parse(filename)['status'] == 'invalid_input' or any(map(_forbidden, pattern))):
        raise ValueError('unsafe or oversized name/pattern')
    def logical(value):
        p = parse(value)
        return p['stem'] + '.' + p['canonical_suffix'] if p['status'] == 'arabic_valid' else value
    s, pattern = logical(filename), logical(pattern)
    # Bounded DP avoids regex injection and exponential wildcard backtracking.
    previous = [True] + [False]*len(s)
    for c in pattern:
        current = [previous[0] and c == '*'] + [False]*len(s)
        for j, char in enumerate(s, 1):
            current[j] = (previous[j] or current[j-1]) if c == '*' else (previous[j-1] and (c == '?' or c == char))
        previous = current
    return previous[-1]


def _verified(registry: VerifiedRegistry) -> VerifiedRegistry:
    if not isinstance(registry, VerifiedRegistry):
        raise RegistrySignatureError('verified registry object required')
    return registry


def mime_of(extension: str, registry: VerifiedRegistry) -> dict[str, Any]:
    registry = _verified(registry)
    evidence = {'registry_sha256':registry.sha256,'signer':registry.signer,'sequence':registry.sequence}
    canonical = normalize(extension)
    if canonical is None:
        return {'status':'outside_profile', 'extension':None, 'mime':None, **evidence}
    entry = registry.lookup(canonical)
    if entry is None:
        return {'status':'unknown', 'extension':canonical, 'mime':None, **evidence}
    return {'status':entry.mime_status, 'extension':entry.extension, 'mime':entry.mime,
            'latin':entry.latin, 'source':entry.source, **evidence}


def _registered(registry):
    return ((key, entry) for key, entry in sorted(_verified(registry).entries.items())
            if entry.mime_status == 'registered' and entry.mime is not None)


def linux_mime_xml(registry: VerifiedRegistry) -> str:
    """Shared-mime-info package; caller explicitly chooses where to install."""
    root = ET.Element('mime-info', {'xmlns':'http://www.freedesktop.org/standards/shared-mime-info'})
    groups = {}
    for ext, entry in _registered(registry):
        if entry.mime not in groups:
            groups[entry.mime] = ET.SubElement(root, 'mime-type', {'type':entry.mime})
        # Force the general glob matcher instead of the suffix-trie fast path:
        # on the tested GLib/shared-mime-info stack the latter missed Arabic
        # suffixes. At least one basename character precedes the ASCII dot.
        ET.SubElement(groups[entry.mime], 'glob', {'pattern':'?*[.]'+ext, 'weight':'50', 'case-sensitive':'true'})
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding='unicode') + '\n'


def integration_plan(registry: VerifiedRegistry) -> dict[str, Any]:
    """Declarative proposals; no registry edits, app launch or OS assumptions."""
    rows = [{'arabic':ext, 'latin':entry.latin, 'mime':entry.mime,
             'source':entry.source} for ext, entry in _registered(registry)]
    groups = {}
    for row in rows:
        groups.setdefault(row['mime'], []).append(row['arabic'])
    return {'status':'preview_only', 'registry_sha256':registry.sha256, 'sequence':registry.sequence,
            'signer':registry.signer,
            'windows': [{'extension':'.'+r['arabic'], 'content_type':r['mime'],
                         'proposed_key':'HKCU\\Software\\Classes\\.'+r['arabic'],
                         'progid':None, 'set_default_app':False} for r in rows],
            'macos': [{'mime':mime, 'filename_extensions':extensions,
                       'uti':None, 'quicklook_provider':None} for mime, extensions in sorted(groups.items())],
            'office': [{'extension':'.'+r['arabic'], 'equivalent_latin':'.'+r['latin'],
                        'mime':r['mime'], 'default_app':None} for r in rows],
            'linux_shared_mime_info':linux_mime_xml(registry), 'browser_mapping':rows}


def download_headers(filename: str, registry: VerifiedRegistry) -> dict[str, Any]:
    """Extension-derived MIME is metadata, never proof of content. Safe download.
    Serving inline or trusting content requires independent content validation.
    """
    registry = _verified(registry)
    p = parse(filename)
    if p['status'] == 'invalid_input' or not filename or len(filename.encode('utf-8')) > 1024:
        raise ValueError('unsafe download name')
    hint = mime_of(p['canonical_suffix'], registry) if p['status']=='arabic_valid' else {'status':'unknown','mime':None}
    return {'declared_type_hint':hint, 'headers':{'Content-Type':'application/octet-stream',
             'Content-Disposition':"attachment; filename*=UTF-8''"+quote(filename, safe=''),
             'X-Content-Type-Options':'nosniff'}}


class MigrationError(ValueError):
    pass


def _basename(value):
    if (not isinstance(value,str) or value in ('','.','..') or parse(value)['status']=='invalid_input'
            or len(value.encode('utf-8')) > 255):
        raise MigrationError('expected safe single filename (not path)')
    return value


def _portable_key(name):
    # Conservative extra collision guard only; never used for normative parsing.
    return unicodedata.normalize('NFC', name).casefold().rstrip(' .')


def _identity(st):
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns]


def _stat(dirfd, name):
    try:
        return os.stat(name, dir_fd=dirfd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _same(st, identity):
    return st is not None and stat.S_ISREG(st.st_mode) and _identity(st)==identity


def _rename_exclusive(dirfd, source, destination):
    # Linux renameat2(RENAME_NOREPLACE): never overwrite. No unsafe fallback.
    if sys.platform != 'linux':
        raise MigrationError('exclusive migration mutation is Linux-only in this prototype')
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, 'renameat2', None)
    if rename is None:
        raise MigrationError('renameat2 unavailable; refusing mutation')
    rename.argtypes = [ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(dirfd, os.fsencode(source), dirfd, os.fsencode(destination), 1) != 0:
        n = ctypes.get_errno()
        raise MigrationError('exclusive rename refused: '+os.strerror(n))


def _dir(directory, *, mutate=False):
    if mutate and sys.platform!='linux':
        raise MigrationError('mutation supported on Linux only')
    fd = os.open(directory, os.O_RDONLY | getattr(os,'O_DIRECTORY',0) | getattr(os,'O_NOFOLLOW',0))
    if mutate:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            os.close(fd)
            raise MigrationError('mutation requires owner-controlled non-group/world-writable directory')
    return fd


def _plan(fd, filename, registry, *, compat_link):
    name = _basename(filename)
    parsed = parse(name)
    if parsed['raw_suffix'] is None:
        raise MigrationError('no eligible suffix')
    if parsed['status']=='arabic_valid':
        entry = registry.lookup(parsed['canonical_suffix'])
        candidates = [entry] if entry is not None and entry.mime_status=='registered' else []
    elif _LATIN.fullmatch(parsed['raw_suffix']):
        candidates = [entry for ext,entry in _registered(registry)
                      if ext==entry.extension and entry.latin==parsed['raw_suffix']]
    else:
        candidates = []
    if len(candidates)!=1:
        raise MigrationError('unknown, unregistered or ambiguous reverse mapping')
    dest = _basename(parsed['stem']+'.'+candidates[0].extension)
    if name==dest:
        raise MigrationError('already canonical')
    st = _stat(fd,name)
    if st is None or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise MigrationError('source must be a single-linked regular file')
    if any(_portable_key(other)==_portable_key(dest) for other in os.listdir(fd) if other!=name):
        raise MigrationError('destination or portable-equivalent name already exists')
    d = os.fstat(fd)
    body = {'schema':1,'source':name,'destination':dest,'identity':_identity(st),
            'directory_identity':[d.st_dev,d.st_ino], 'registry_sha256':registry.sha256,
            'sequence':registry.sequence,'compat_link':bool(compat_link)}
    return {**body,'plan_id':_plan_id(body)}


def _plan_id(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=True, separators=(',',':')).encode('ascii')).hexdigest()


def plan(directory, filename, registry, *, compat_link=False):
    fd = _dir(directory)
    try:
        return _plan(fd,filename,_verified(registry),compat_link=compat_link)
    finally:
        os.close(fd)


def _write_journal(fd, name, record):
    raw = (json.dumps(record,sort_keys=True,ensure_ascii=True)+'\n').encode('ascii')
    f = os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600,dir_fd=fd)
    with os.fdopen(f,'wb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    os.fsync(fd)


def _read_journal(fd,name):
    jf=os.open(name,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0),dir_fd=fd)
    with os.fdopen(jf,'rb') as stream:
        st=os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:
            raise MigrationError('untrusted local journal')
        raw=stream.read(4097)
    if len(raw)>4096:
        raise MigrationError('oversized journal')
    return json.loads(raw)


def apply(directory, filename, registry, *, confirm, compat_link=False):
    """Replan and require exact preview id; durable intent before rename.
    Caller must ensure exclusive control of directory (no concurrent writers).
    """
    fd = _dir(directory,mutate=True)
    try:
        p = _plan(fd,filename,_verified(registry),compat_link=compat_link)
        if confirm!=p['plan_id']:
            raise MigrationError('preview confirmation no longer matches')
        journal='.imtidad-'+p['plan_id']+'.json'
        _write_journal(fd,journal,p)
        if not _same(_stat(fd,p['source']),p['identity']):
            raise MigrationError('source changed; preserve journal for review')
        _rename_exclusive(fd,p['source'],p['destination']); os.fsync(fd)
        if not _same(_stat(fd,p['destination']),p['identity']):
            raise MigrationError('identity mismatch after rename; stop for review')
        if compat_link:
            # Link target is a basename. symlink() will refuse an existing name.
            os.symlink(p['destination'],p['source'],dir_fd=fd); os.fsync(fd)
            link=_stat(fd,p['source'])
            if link is None or not stat.S_ISLNK(link.st_mode) or os.readlink(p['source'],dir_fd=fd)!=p['destination']:
                raise MigrationError('compatibility link changed; inspect journal')
            _write_journal(fd,journal+'.link',{'plan_id':p['plan_id'],'link_identity':_identity(link)})
        return {'status':'applied','journal':journal,**p}
    finally:
        os.close(fd)


def rollback(directory, journal):
    """Restore same inode without overwriting; retain journal as audit evidence.
    Journal is local trusted user-owned intent, not a remotely supplied plan.
    """
    if not isinstance(journal,str) or not re.fullmatch(r'\.imtidad-[0-9a-f]{64}\.json',journal):
        raise MigrationError('invalid journal basename')
    fd = _dir(directory,mutate=True)
    try:
        p=_read_journal(fd,journal)
        if type(p) is not dict or set(p)!={'schema','source','destination','identity','directory_identity','registry_sha256','sequence','compat_link','plan_id'}:
            raise MigrationError('malformed journal')
        ident=p.pop('plan_id'); d=os.fstat(fd)
        if (p['schema']!=1 or ident!=_plan_id(p) or journal!='.imtidad-'+ident+'.json' or p['directory_identity']!=[d.st_dev,d.st_ino]
                or not isinstance(p['identity'],list) or len(p['identity'])!=4 or not all(type(n) is int for n in p['identity'])
                or type(p['compat_link']) is not bool or not isinstance(p['registry_sha256'],str) or not _HEX.fullmatch(p['registry_sha256'])):
            raise MigrationError('journal identity mismatch')
        source,dest=_basename(p['source']),_basename(p['destination'])
        if source==dest: raise MigrationError('invalid same-name journal')
        old,new=_stat(fd,source),_stat(fd,dest)
        if _same(old,p['identity']) and new is None:
            return {'status':'already_restored','journal':journal}
        if not _same(new,p['identity']):
            raise MigrationError('migrated file missing or changed; no mutation')
        if old is not None:
            if not (p['compat_link'] and stat.S_ISLNK(old.st_mode) and os.readlink(source,dir_fd=fd)==dest):
                raise MigrationError('original name occupied; no overwrite')
            try:
                link_receipt=_read_journal(fd,journal+'.link')
            except (OSError,ValueError) as exc:
                raise MigrationError('compatibility-link receipt missing or invalid; manual review required') from exc
            if link_receipt!={'plan_id':ident,'link_identity':_identity(old)}:
                raise MigrationError('compatibility link changed; no deletion')
            # Under exclusive control only; if interrupted here, retry sees absent original.
            os.unlink(source,dir_fd=fd); os.fsync(fd)
        _rename_exclusive(fd,dest,source); os.fsync(fd)
        if not _same(_stat(fd,source),p['identity']):
            raise MigrationError('identity mismatch after restoration; stop for review')
        return {'status':'restored','journal':journal}
    finally:
        os.close(fd)


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    sub=cli.add_subparsers(dest='command',required=True)
    for cmd in ('parse','render','match'):
        p=sub.add_parser(cmd); p.add_argument('filename')
        if cmd=='match': p.add_argument('pattern')
    for cmd in ('mime','linux-xml','integration','headers','plan','apply'):
        p=sub.add_parser(cmd); p.add_argument('--registry',required=True); p.add_argument('--keyring',required=True)
        p.add_argument('--fingerprint',required=True); p.add_argument('--minimum-sequence',type=int,required=True); p.add_argument('--checkpoint-sha256')
        if cmd=='mime': p.add_argument('extension')
        if cmd=='headers': p.add_argument('filename')
        if cmd in ('plan','apply'):
            p.add_argument('directory');p.add_argument('filename');p.add_argument('--compat-link',action='store_true')
        if cmd=='apply': p.add_argument('--confirm',required=True)
    p=sub.add_parser('rollback');p.add_argument('directory');p.add_argument('journal')
    a=cli.parse_args()
    try:
        if a.command=='parse': result=parse(a.filename)
        elif a.command=='render': result=render(a.filename)
        elif a.command=='match': result=match(a.filename,a.pattern)
        elif a.command=='rollback': result=rollback(a.directory,a.journal)
        else:
            reg=load(a.registry,keyring=a.keyring,policy=TrustPolicy(a.fingerprint,a.minimum_sequence,a.checkpoint_sha256))
            if a.command=='mime': result=mime_of(a.extension,reg)
            elif a.command=='linux-xml': print(linux_mime_xml(reg),end=''); return
            elif a.command=='integration': result=integration_plan(reg)
            elif a.command=='headers': result=download_headers(a.filename,reg)
            elif a.command=='plan': result=plan(a.directory,a.filename,reg,compat_link=a.compat_link)
            else: result=apply(a.directory,a.filename,reg,confirm=a.confirm,compat_link=a.compat_link)
        print(json.dumps(result,ensure_ascii=True,sort_keys=True))
    except (RegistrySignatureError,MigrationError,ValueError,OSError) as exc:
        cli.exit(1,'imtidad: '+str(exc)+'\n')


if __name__=='__main__':
    main()
