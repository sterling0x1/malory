"""PC and shadPS4 watch evidence. Decode once per stop per batch, evaluate each register sample separately."""
import re
from malory_host_watch import _int, _proven_start, decode_stop, find_writer


def _family(name):
    if re.fullmatch(r'r(?:[89]|1[0-5])[dwb]?', name):
        return name.rstrip('dwb')
    for reg in ('ax', 'bx', 'cx', 'dx', 'di', 'si', 'sp', 'bp'):
        if name in ('r'+reg, 'e'+reg, reg, reg+'l') or (reg.endswith('x') and name in (reg[0]+'h', reg[0]+'l')):
            return 'r'+reg
    return name


def _operand(cs, ins):
    # Unsupported memory operations remain unresolved. Never infer the transfer
    # width from the watch size or assume post-hit registers still hold their input.
    op = ins.mnemonic.split()[-1]
    if op == 'lea' or op.startswith(('prefetch', 'nop')):
        return None
    memory = [o for o in ins.operands if o.type == cs.CS_OP_MEM]
    if not memory:
        return None
    row = dict(address=f'0x{ins.address:X}', mnemonic=f'{ins.mnemonic} {ins.op_str}', size=ins.size)
    if len(memory) != 1 or op.startswith(('bt','mask','vmask','vpmask','vgather','vscatter','xsave','xrstor','clflush','invlpg')):
        return row
    operand = memory[0]
    m = operand.mem
    access = operand.access
    # Some bundled x86 operand tables label a SIMD memory destination as
    # read-only. For unmasked, two-operand moves Intel syntax gives direction.
    if (re.fullmatch(r'v?mov(?:ss|sd|ups|upd|aps|apd|dq[au](?:8|16|32|64)?|d|q)', op)
            and len(ins.operands) == 2 and '{' not in ins.op_str):
        access = 2 if ins.operands[0].type == cs.CS_OP_MEM else 1
    if ins.reg_name(m.segment) in ('fs','gs') or not operand.size or access not in (1,2,3):
        return row
    if op in ('push','pop','call','ret','jmp') or ins.mnemonic.startswith('rep'):
        return row
    base = ins.reg_name(m.base) or ''
    index = ins.reg_name(m.index) or ''
    changed = {_family(ins.reg_name(n) or '') for n in ins.regs_access()[1]}
    if any(_family(key) in changed for key in (base, index) if key and key not in ('rip','eip')):
        return row
    # Capstone can report incomplete operand flags for conditional and masked stores.
    if '{' in ins.op_str or op.startswith(('cmpxchg','xlat','lods','scas','stos','cmpsb','movdir')):
        return row
    row.update(kind={1:'Read',2:'Write',3:'Read + write'}[access], width=operand.size,
               base=base, index=index, scale=m.scale, disp=m.disp, bits=ins.addr_size*8)
    return row


def decode_window(cs, data, rip):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    choices = []
    for back in range(1, 16):
        ins = next(decoder.disasm(data[15-back:15], rip-back, 1), None)
        if ins is not None and ins.size == back:
            choice = _operand(cs, ins)
            if choice:
                choices.append(choice)
    # A partially completed repeated string operation can stop on the instruction.
    here = next(decoder.disasm(data[15:], rip, 1), None)
    if here and here.mnemonic.startswith('rep') and here.mnemonic.split()[-1].startswith(('movs','stos','cmps','scas','lods')):
        choices.append(dict(address=f'0x{rip:X}', mnemonic=here.mnemonic, size=here.size))
    return choices


async def read_stop(fetch, rip, capstone):
    # RegLatch returns contiguous bytes even for undecodable rows. Reassemble a
    # single bounded window so alternate instruction starts use the same bytes.
    if rip >= 16:
        reply = await fetch('disasm', dict(address=f'0x{rip-15:X}', length=30, limit=30, mode=64))
        raw = bytearray()
        for row in (reply.get('result') or []) if reply and reply.get('ok') else []:
            if not isinstance(row, dict) or _int(row.get('address')) != rip-15+len(raw):
                break
            try:
                chunk = bytes.fromhex(row.get('bytes') or '')
            except (ValueError, TypeError):
                break
            if not chunk or len(chunk) != row.get('size'):
                break
            raw.extend(chunk)
        if len(raw) == 30:
            try:
                cs = capstone()
                try:
                    return {'choices': decode_window(cs, bytes(raw), rip)}
                except cs.CsError:
                    pass
            except (ImportError, OSError, ValueError, RuntimeError, AttributeError):
                pass
    # A stop near a page edge may have only a short readable prefix.
    return {'legacy': await decode_stop(fetch, rip)}


def _address(row, regs, rip):
    total = row['disp']
    for name, factor in ((row['base'], 1), (row['index'], row['scale'])):
        if name in ('', 'eiz', 'riz'):
            continue
        value = rip if name in ('rip','eip') else _int(regs.get(_family(name)))
        if value is None:
            return None
        total += value * factor
    return total & ((1 << row['bits']) - 1)


async def classify(fetch, stop, rip, regs, lo, hi, mode, pid=None):
    if 'legacy' in stop:
        if mode == 'write':
            return await find_writer(fetch, rip, regs, lo, hi, decoded=stop['legacy'])
        return dict(verified=False, note='Incomplete instruction window. Stop PC only.')
    matches, unresolved, outside = [], [], []
    for row in stop['choices']:
        if mode == 'write' and row.get('kind') == 'Read':
            continue
        at = _address(row, regs, rip) if row.get('kind') else None
        if at is None:
            unresolved.append(row)
        elif at < hi and lo < at + row['width']:
            matches.append(dict(row, effective=f'0x{at:X}'))
        else:
            outside.append(row)
    # Starting at the last opcode byte of a SIMD move may also yield a
    # plausible integer operation. Never resolve a tie by instruction length.
    options = matches + unresolved
    if len(stop['choices']) > 1:
        if 'boundary' not in stop:
            # Kernel capture does not require an attached debugger, so debug_state
            # may lack a pid. Use the process that actually owned the perf ring.
            prove = None
            if pid:
                from malory_x86_boundary import instruction_ending_at
                prove = lambda at: instruction_ending_at(pid, at)
            stop['boundary'] = await _proven_start(fetch, rip, prove)
        if stop['boundary'] is not None:
            options = [r for r in options if _int(r['address']) == stop['boundary']]
            if not options:
                return dict(verified=False, neighbour=any(_int(r['address']) == stop['boundary'] for r in outside),
                            note='The function boundary does not support the proposed instruction.')
    options.sort(key=lambda row: -row['size'])
    if len(options) == 1 and options[0].get('effective'):
        row = options[0]
        proof = 'Function boundary and registers' if stop.get('boundary') else 'Register match'
        return dict(verified=True, address=row['address'], mnemonic=row['mnemonic'], access=row['kind'],
                    effective=row['effective'], width=row['width'], proof=proof,
                    note=f"{row['kind']} · {row['width']} B at {row['effective']} · {proof}")
    if options:
        return dict(verified=False, ambiguous=True,
                    candidates=[dict(address=r['address'], mnemonic=r['mnemonic'], access=r.get('kind'),
                                     effective=r.get('effective'), width=r.get('width')) for r in options],
                    note='Multiple decodings fit.' if len(options)>1 else 'Address could not be verified from the captured registers.')
    return dict(verified=False, neighbour=bool(outside), note='Stop PC only. No confirmed memory access.')
