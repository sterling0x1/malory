"""Malory 3DS cheat library and Gateway engine. GPL-3.0-or-later.

* Library: one JSON file per title ID in the plugin settings directory. Cheats are either
  'value' (keep an address at a value, created from scan results) or 'gateway' (Gateway /
  Action Replay code lines, imported or typed).
* Engine: a Python port of Azahar's Gateway interpreter
  (src/core/cheats/gateway_cheat.cpp, Copyright 2018-2026 Citra Emulator Project / Azahar
  Emulator Project, GPLv2 or any later version). Semantics follow it line by line,
  including its loop and patch quirks, so codes behave as they do in Azahar.
  Joker (DD, button-combo) conditions need Azahar's HID state; Malory treats them as
  "not pressed" and reports such cheats as partially supported.
* Azahar files: cheats/<TITLEID>.txt with '[Name]', '*citra_enabled', '*comment' lines.
"""
from __future__ import annotations

import json
import math
import os
import re
import time
import uuid

LINE_RE = re.compile(r'^[0-9A-Fa-f]{8} [0-9A-Fa-f]{8}$')
ENABLED_TEXT = '*citra_enabled'

T_WRITE32, T_WRITE16, T_WRITE8 = 0x0, 0x1, 0x2
T_GT32, T_LT32, T_EQ32, T_NE32 = 0x3, 0x4, 0x5, 0x6
T_GT16M, T_LT16M, T_EQ16M, T_NE16M = 0x7, 0x8, 0x9, 0xA
T_LOADOFF, T_LOOP = 0xB, 0xC
T_END, T_ENDLOOP, T_FULLEND = 0xD0, 0xD1, 0xD2
T_SETOFF, T_ADDVAL, T_SETVAL = 0xD3, 0xD4, 0xD5
T_IW32, T_IW16, T_IW8 = 0xD6, 0xD7, 0xD8
T_LD32, T_LD16, T_LD8 = 0xD9, 0xDA, 0xDB
T_ADDOFF, T_JOKER, T_PATCH = 0xDC, 0xDD, 0xE
T_NULL = -1
CONDITIONALS = {T_GT32, T_LT32, T_EQ32, T_NE32, T_GT16M, T_LT16M, T_EQ16M, T_NE16M, T_JOKER}
M32 = 0xFFFFFFFF


class CheatLine:
    __slots__ = ('type', 'address', 'value', 'first', 'text', 'valid')

    def __init__(self, text):
        self.text = text
        self.valid = True
        self.type, self.address, self.value, self.first = T_NULL, 0, 0, 0
        if len(text) != 17:
            self.valid = False
            return
        try:
            head = text[0]
            sub = text[1] if head in 'Dd' else ''
            self.type = int(head + sub, 16)
            self.first = int(text[0:8], 16)
            self.address = self.first & 0x0FFFFFFF
            self.value = int(text[9:17], 16)
        except ValueError:
            self.type, self.valid = T_NULL, False


def parse_code(code):
    """Text -> list of CheatLine; accepts newlines or spaces between pairs."""
    tokens = re.findall(r'[0-9A-Fa-f]{8}', code or '')
    if len(tokens) % 2:
        raise ValueError('Gateway codes come in pairs of 8 hex digits')
    lines = [CheatLine(f'{tokens[i].upper()} {tokens[i + 1].upper()}') for i in range(0, len(tokens), 2)]
    if not lines:
        raise ValueError('Enter at least one code line (XXXXXXXX YYYYYYYY)')
    return lines


def uses_joker(lines):
    return any(line.type == T_JOKER for line in lines)


def touches_code(lines):
    """Writes whose base address is in the process image (needs a JIT flush in Azahar)."""
    return any(line.type in (T_WRITE32, T_WRITE16, T_WRITE8, T_PATCH) and 0x00100000 <= line.address < 0x08000000
               for line in lines)


def guarded_undo(lines):
    """Original/patched bytes of guarded code patches (Malory 'Save this edit' cheats):
    5XXXXXXX orig + 0XXXXXXX new, or 9XXXXXXX 0000orig + 1XXXXXXX 0000new, same address."""
    out = {}
    for first, second in zip(lines, lines[1:]):
        if first.address != second.address:
            continue
        if first.type == T_EQ32 and second.type == T_WRITE32:
            out[first.address] = (first.value.to_bytes(4, 'little'), second.value.to_bytes(4, 'little'))
        elif first.type == T_EQ16M and second.type == T_WRITE16 and not (first.value >> 16):
            out[first.address] = ((first.value & 0xFFFF).to_bytes(2, 'little'), (second.value & 0xFFFF).to_bytes(2, 'little'))
    return out


def targets(lines):
    """Absolute addresses a cheat touches, for "go to". Pointer/offset codes make later
    addresses relative, so the list stops there."""
    out, seen = [], set()
    for line in lines:
        if line.type in (T_LOADOFF, T_SETOFF, T_ADDOFF):
            break
        if line.type in (T_WRITE32, T_WRITE16, T_WRITE8, T_PATCH, T_GT32, T_LT32, T_EQ32, T_NE32,
                         T_GT16M, T_LT16M, T_EQ16M, T_NE16M) and line.address not in seen:
            seen.add(line.address)
            code = 0x00100000 <= line.address < 0x08000000
            out.append({'address': f'0x{line.address:08X}', 'kind': 'code' if code else 'data'})
            if len(out) >= 8:
                break
    return out


def execute(lines, mem):
    """Run one pass of a Gateway cheat. `mem` provides read(vaddr, width) -> int and
    write(vaddr, width, value). Mirrors GatewayCheat::Execute."""
    offset = reg = loop_count = loop_back = if_flag = 0
    loop_flag = False
    cur = 0
    n = len(lines)

    def patch(line):
        nonlocal cur
        if if_flag > 0:
            cur += int(math.ceil(line.value / 8.0))
            return
        num = line.value
        addr = (line.address + offset) & M32
        first, bit = True, 0
        if num > 0:
            cur += 1
        while num >= 4:
            if cur >= n:
                return
            tmp = lines[cur].first if first else lines[cur].value
            if not first and num > 4:
                cur += 1
            first = not first
            mem.write(addr, 4, tmp)
            addr, num = (addr + 4) & M32, num - 4
        while num > 0:
            if cur >= n:
                return
            tmp = (lines[cur].first if first else lines[cur].value) >> bit
            mem.write(addr, 1, tmp & 0xFF)
            addr, num, bit = (addr + 1) & M32, num - 1, bit + 8

    while cur < n:
        line = lines[cur]
        t = line.type
        if if_flag > 0:
            if t in CONDITIONALS:
                if_flag += 1
            elif t == T_PATCH:
                patch(line)
            elif t == T_END:
                if_flag -= 1 if if_flag > 0 else 0
            elif t == T_FULLEND:
                if loop_flag:
                    cur = loop_back - 1
                else:
                    offset = reg = loop_count = if_flag = 0
                    loop_flag = False
            cur += 1
            continue
        if t in (T_WRITE32, T_WRITE16, T_WRITE8):
            width = {T_WRITE32: 4, T_WRITE16: 2, T_WRITE8: 1}[t]
            addr = (line.address + offset) & M32
            value = line.value & ((1 << (width * 8)) - 1)
            if mem.read(addr, width) != value:
                mem.write(addr, width, value)
        elif t in (T_GT32, T_LT32, T_EQ32, T_NE32):
            val = mem.read((line.address + offset) & M32, 4)
            ok = {T_GT32: line.value > val, T_LT32: line.value < val,
                  T_EQ32: line.value == val, T_NE32: line.value != val}[t]
            if not ok:
                if_flag += 1
        elif t in (T_GT16M, T_LT16M, T_EQ16M, T_NE16M):
            val = mem.read((line.address + offset) & M32, 2)
            want, mask = line.value & 0xFFFF, (~line.value >> 16) & 0xFFFF
            masked = mask & val
            ok = {T_GT16M: want > masked, T_LT16M: want < masked,
                  T_EQ16M: want == masked, T_NE16M: want != masked}[t]
            if not ok:
                if_flag += 1
        elif t == T_LOADOFF:
            offset = mem.read((line.address + offset) & M32, 4)
        elif t == T_LOOP:
            loop_flag = loop_count < line.value
            loop_count += 1
            loop_back = cur
        elif t == T_END:
            if if_flag > 0:
                if_flag -= 1
        elif t == T_ENDLOOP:
            if loop_flag:
                cur = loop_back - 1
            else:
                loop_count = 0
        elif t == T_FULLEND:
            if loop_flag:
                cur = loop_back - 1
            else:
                offset = reg = loop_count = if_flag = 0
                loop_flag = False
        elif t == T_SETOFF:
            offset = line.value
        elif t == T_ADDVAL:
            reg = (reg + line.value) & M32
        elif t == T_SETVAL:
            reg = line.value
        elif t in (T_IW32, T_IW16, T_IW8):
            width = {T_IW32: 4, T_IW16: 2, T_IW8: 1}[t]
            addr = (line.value + offset) & M32
            value = reg & ((1 << (width * 8)) - 1)
            if mem.read(addr, width) != value:
                mem.write(addr, width, value)
            offset = (offset + width) & M32
        elif t in (T_LD32, T_LD16, T_LD8):
            width = {T_LD32: 4, T_LD16: 2, T_LD8: 1}[t]
            reg = mem.read((line.value + offset) & M32, width)
        elif t == T_ADDOFF:
            offset = (offset + line.value) & M32
        elif t == T_JOKER:
            if_flag += 1  # button state is Azahar-internal: treat as not pressed
        elif t == T_PATCH:
            patch(line)
        cur += 1


# ------------------------------------------------------------------ Azahar files
def read_azahar_file(path):
    """Parse an Azahar cheats/<TITLEID>.txt (GatewayCheat::LoadFile)."""
    cheats, name, lines, comments, enabled = [], '', [], [], False
    try:
        with open(path, encoding='utf-8', errors='replace') as handle:
            raw = handle.read().split('\n')
    except OSError:
        return []

    def flush():
        if lines:
            cheats.append({'name': name, 'code': '\n'.join(lines), 'enabled': enabled, 'notes': '\n'.join(comments)})

    for text in raw:
        text = text.replace('\x00', '').strip()
        if len(text) >= 2 and text[0] == '[':
            flush()
            name, lines, comments, enabled = text[1:-1], [], [], False
        elif text and text[0] == '*':
            if text == ENABLED_TEXT:
                enabled = True
            else:
                comments.append(text[1:])
        elif text:
            lines.append(text)
    flush()
    return cheats


def format_azahar_file(cheats):
    """GatewayCheat::ToString for each cheat."""
    out = []
    for cheat in cheats:
        out.append(f"[{cheat['name']}]")
        if cheat.get('enabled'):
            out.append(ENABLED_TEXT)
        for comment in (cheat.get('notes') or '').split('\n'):
            if comment:
                out.append('*' + comment)
        out.extend(line for line in cheat['code'].split('\n') if line.strip())
        out.append('')
    return '\n'.join(out) + ('\n' if out else '')


# -------------------------------------------------------------------- library
class CheatLibrary:
    """Per-title JSON files in <settings>/azahar-cheats/."""

    def __init__(self, directory):
        self.directory = directory

    def _path(self, title_id):
        if not re.fullmatch(r'[0-9A-F]{16}', title_id or ''):
            raise ValueError('Unknown 3DS title; cheats need a title ID')
        return os.path.join(self.directory, title_id + '.json')

    def load(self, title_id):
        try:
            with open(self._path(title_id), encoding='utf-8') as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return {'title_id': title_id, 'name': '', 'cheats': []}
        except (OSError, ValueError):
            return {'title_id': title_id, 'name': '', 'cheats': []}
        data.setdefault('cheats', [])
        return data

    def save(self, title_id, data):
        os.makedirs(self.directory, exist_ok=True)
        path = self._path(title_id)
        tmp = path + '.tmp'
        data['updated'] = int(time.time())
        with open(tmp, 'w', encoding='utf-8') as handle:
            json.dump(data, handle, indent=1)
        os.replace(tmp, path)

    def rename(self, title_id, cheat_id, name):
        name = ' '.join(str(name or '').split())[:80]
        if not name:
            raise ValueError('Type a name first')
        data = self.load(title_id)
        for cheat in data['cheats']:
            if cheat.get('id') == cheat_id:
                cheat['name'] = name
                self.save(title_id, data)
                return data
        raise ValueError('That cheat no longer exists')

    def remove(self, title_id, cheat_id):
        data = self.load(title_id)
        kept = [c for c in data['cheats'] if c.get('id') != cheat_id]
        if len(kept) == len(data['cheats']):
            raise ValueError('That cheat no longer exists')
        data['cheats'] = kept
        self.save(title_id, data)
        return data

    def titles(self):
        out = []
        try:
            names = sorted(os.listdir(self.directory))
        except OSError:
            return out
        for name in names:
            if name.endswith('.json') and re.fullmatch(r'[0-9A-F]{16}\.json', name):
                data = self.load(name[:-5])
                out.append({'title_id': name[:-5], 'name': data.get('name') or name[:-5],
                            'count': len(data['cheats']), 'enabled': sum(1 for c in data['cheats'] if c.get('enabled'))})
        return out

    def any_enabled(self):
        return any(t['enabled'] for t in self.titles())

    @staticmethod
    def new_id():
        return uuid.uuid4().hex[:12]
