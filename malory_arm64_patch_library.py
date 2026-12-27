"""Portable, schema-checked ARM64 patch files in Decky's persistent settings.

V1 stores an absolute guest VA (manual relocation only). V2 also pins the
Switch Program ID and module-relative offset. Both verify the original 36-byte
code fingerprint before applying; saved addresses are never trusted blindly.
"""

import hashlib
import json
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from malory_eden_module_map import GuestModuleError, valid_program_id, validate_locator


class Arm64PatchLibraryError(ValueError):
    pass


class Arm64PatchLibrary:
    def __init__(self, settings_directory):
        self.directory = Path(settings_directory) / 'arm64-patches'

    @staticmethod
    def _validate(record):
        if not isinstance(record, dict) or record.get('format') != 'malory.arm64.patch' or record.get('version') not in (1, 2):
            raise Arm64PatchLibraryError('Unsupported Malory ARM64 patch file')
        if not isinstance(record.get('id'), str) or not re.fullmatch(r'[0-9a-f]{32}', record['id']):
            raise Arm64PatchLibraryError('Invalid patch file identifier')
        for key, size in (('name', 80), ('game', 100)):
            text = record.get(key)
            if not isinstance(text, str) or not 1 <= len(text.strip()) <= size or any(ord(x) < 32 for x in text):
                raise Arm64PatchLibraryError('Invalid patch ' + key)
        if not isinstance(record.get('game_version', ''), str) or len(record.get('game_version', '')) > 40:
            raise Arm64PatchLibraryError('Invalid patch game version')
        at = record.get('address')
        if not isinstance(at, str) or not re.fullmatch(r'0x[0-9A-F]{1,16}', at) or int(at, 16) % 4:
            raise Arm64PatchLibraryError('Invalid guest ARM64 instruction address')
        for key, chars in (('original_bytes', 8), ('replacement_bytes', 8), ('context_bytes', 72)):
            value = record.get(key)
            if not isinstance(value, str) or not re.fullmatch(r'[0-9A-F]{%s}' % chars, value):
                raise Arm64PatchLibraryError('Invalid patch ' + key)
        before, after = record['original_bytes'], record['replacement_bytes']
        context = record['context_bytes']
        if before == after or context[32:40] != before:
            raise Arm64PatchLibraryError('Inconsistent original instruction fingerprint')
        digest = hashlib.sha256(bytes.fromhex(context)).hexdigest()
        if record.get('context_sha256') != digest:
            raise Arm64PatchLibraryError('Corrupt ARM64 patch fingerprint')
        if not isinstance(record.get('created_at'), str) or len(record['created_at']) > 40:
            raise Arm64PatchLibraryError('Missing creation timestamp')
        if record['version'] == 2:
            if not valid_program_id(record.get('program_id')):
                raise Arm64PatchLibraryError('Patch is missing a valid Switch Program ID')
            try:
                validate_locator(record.get('locator'))
            except GuestModuleError as exc:
                raise Arm64PatchLibraryError(str(exc)) from exc
        return record

    def _path(self, identifier):
        if not isinstance(identifier, str) or not re.fullmatch(r'[0-9a-f]{32}', identifier):
            raise Arm64PatchLibraryError('Invalid saved patch identifier')
        return self.directory / (identifier + '.rpatch')

    def save(self, name, game, snapshot, game_version=''):
        if not isinstance(snapshot, dict):
            raise Arm64PatchLibraryError('No verified ARM64 instruction snapshot supplied')
        relocatable = 'program_id' in snapshot and 'locator' in snapshot
        if not relocatable:
            raise Arm64PatchLibraryError('Cannot save a portable patch: Eden GDB module information is unavailable')
        record = {'format': 'malory.arm64.patch', 'version': 2, 'id': uuid.uuid4().hex,
                  'name': name.strip() if isinstance(name, str) else name,
                  'game': game.strip() if isinstance(game, str) else game,
                  'game_version': str(game_version or '').strip()[:40],
                  'address': snapshot.get('address'),
                  'program_id': snapshot.get('program_id'),
                  'locator': snapshot.get('locator'),
                  'original_bytes': snapshot.get('original_bytes'),
                  'replacement_bytes': snapshot.get('replacement_bytes'),
                  'context_bytes': snapshot.get('context_bytes'),
                  'context_sha256': snapshot.get('context_sha256'),
                  'created_at': datetime.now(timezone.utc).isoformat(timespec='seconds')}
        self._validate(record)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', prefix='patch-', suffix='.tmp',
                                             dir=self.directory, delete=False) as stream:
                tmp = Path(stream.name)
                json.dump(record, stream, indent=2, sort_keys=True)
                stream.write('\n')
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self._path(record['id']))
        finally:
            if tmp is not None and tmp.exists():
                tmp.unlink()
        return record

    def rename(self, identifier, name):
        """Change only the display name; the fingerprint and bytes are untouched."""
        name = ' '.join(str(name or '').split())[:80]
        if not name:
            raise Arm64PatchLibraryError('Type a name first')
        record = self.load(identifier)
        record['name'] = name
        self._validate(record)
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', prefix='patch-', suffix='.tmp',
                                             dir=self.directory, delete=False) as stream:
                tmp = Path(stream.name)
                json.dump(record, stream, indent=2, sort_keys=True)
                stream.write('\n')
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self._path(identifier))
        finally:
            if tmp is not None and tmp.exists():
                tmp.unlink()
        return record

    def load(self, identifier):
        path = self._path(identifier)
        if path.is_symlink():
            raise Arm64PatchLibraryError('Patch file cannot be a symbolic link')
        if not path.is_file():
            raise Arm64PatchLibraryError('Patch file not found')
        if path.stat().st_size > 16_384:
            raise Arm64PatchLibraryError('Patch file is too large')
        with path.open(encoding='utf-8') as stream:
            record = self._validate(json.load(stream))
        if record['id'] != identifier:
            raise Arm64PatchLibraryError('Patch file identifier does not match its filename')
        return record

    def delete(self, identifier):
        """Permanently remove exactly one verified .rpatch from our settings dir.

        No caller-supplied paths, glob patterns, symlinks, or imported files
        with mismatching identifiers are eligible for removal.
        """
        record = self.load(identifier)
        path = self._path(identifier)
        if path.is_symlink():
            raise Arm64PatchLibraryError('Patch file cannot be a symbolic link')
        path.unlink()
        return {'id': identifier, 'name': record['name'], 'deleted': True}

    def list(self):
        if not self.directory.is_dir():
            return []
        records = []
        for path in sorted(self.directory.glob('*.rpatch'))[:500]:
            try:
                records.append(self.load(path.stem))
            except (ValueError, OSError, json.JSONDecodeError):
                continue  # A corrupt/imported file must not hide healthy ones.
        return sorted(records, key=lambda row: row['created_at'], reverse=True)
