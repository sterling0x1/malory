/** Conceptual x86-64 → ARM64 instruction glossary for the Deck UI.
 * This is deliberately NOT a transpiler. Operand forms, flags, stack and
 * memory-ordering semantics can require multiple ARM64 instructions.
 */
export type Arm64Idea = { op: string; note: string }

const cc:Record<string,string> = {
  e:'EQ',z:'EQ',ne:'NE',nz:'NE',a:'HI',nbe:'HI',ae:'HS',nb:'HS',nc:'HS',
  b:'LO',c:'LO',nae:'LO',be:'LS',na:'LS',g:'GT',nle:'GT',ge:'GE',nl:'GE',
  l:'LT',nge:'LT',le:'LE',ng:'LE',s:'MI',ns:'PL',o:'VS',no:'VC',
  p:'VS?',pe:'VS?',np:'VC?',po:'VC?'
}

export function x86Arm64Idea(instruction?:string):Arm64Idea|null {
  const text=(instruction||'').trim().toLowerCase()
  const match=/^(?:(?:lock|rep|repe|repne)\s+)?([a-z][a-z0-9_.]*)\b\s*(.*)$/.exec(text)
  if(!match)return null
  const op=match[1], operands=match[2]
  // String operations, parity tests and lock-prefixed RMW instructions
  // have important implicit behavior: don't fabricate a single opcode.
  if(/^(?:rep|repe|repne|lock)\s+/.test(text))return null
  const parts=operands.split(',')
  const memDst=(parts[0]||'').includes('[')
  const memSrc=parts.slice(1).join(',').includes('[')
  const anyMem=memDst||memSrc
  const idea=(arm:string,note:string):Arm64Idea=>({op:arm,note})
  if(op==='mov'||op==='movabs'){
    if(memDst)return idea('STR','write to memory; addressing syntax differs')
    if(memSrc)return idea('LDR','read from memory; addressing syntax differs')
    return idea(op==='movabs'?'MOVZ/MOVK':'MOV','copy register/immediate; large constants may need a sequence')
  }
  if(op==='movzx'||op==='movsx'||op==='movsxd'){
    const signed=op!=='movzx'
    const byte=/\bbyte\b/.test(operands),word=/\bword\b/.test(operands)
    const suffix=byte?'B':word?'H':'W'
    const mapped=memSrc?(signed?'LDRS'+suffix:'LDR'+suffix):(signed?'SXT'+suffix:'UXT'+suffix)
    return idea(mapped,'load/extend to a wider register; exact width matters')
  }
  if(op==='lea')return idea('ADD / ADR','calculate an address; no memory read')
  if(op==='push'||op==='pop')return idea(op==='push'?'STR + SP':'LDR + SP','stack adjustment is explicit on ARM64')
  if(op==='call')return idea(memSrc?'LDR + BLR':/\b(?:r(?:ax|bx|cx|dx|si|di|[89]|1[0-5])|e(?:ax|bx|cx|dx))\b/.test(operands)?'BLR':'BL','branch with link; ARM64 uses LR rather than pushing a return address')
  if(op==='jmp')return idea(memSrc?'LDR + BR':/\b(?:r(?:ax|bx|cx|dx|si|di|[89]|1[0-5]))\b/.test(operands)?'BR':'B','unconditional branch')
  if(op==='ret'||op==='retn'||op==='retf')return idea('RET','return; x86 pops return address, ARM64 normally uses LR')
  if(op==='nop')return idea('NOP','do nothing')
  if(op==='int3')return idea('BRK','debugger breakpoint')
  if(op==='syscall')return idea('SVC','supervisor call; OS calling convention differs')
  if(op==='ud2')return idea('UDF','undefined instruction / intentional trap')
  if(op==='cmp')return idea(anyMem?'LDR + CMP':'CMP','compare and set flags; signed conditions differ')
  if(op==='test')return idea(anyMem?'LDR + TST':'TST','bitwise AND for condition flags; flags differ')
  const arithmetic:Record<string,string>={add:'ADD/ADDS',sub:'SUB/SUBS',and:'AND/ANDS',or:'ORR',xor:'EOR',
    inc:'ADD #1',dec:'SUB #1',neg:'NEG',not:'MVN',imul:'MUL',mul:'MUL',idiv:'SDIV',div:'UDIV',
    shl:'LSL',sal:'LSL',shr:'LSR',sar:'ASR',shld:'EXTR/LSL',shrd:'EXTR/LSR'}
  if(arithmetic[op])return idea(anyMem?`LDR + ${arithmetic[op]} + STR`:arithmetic[op],
    anyMem?'x86 can modify memory directly; ARM64 needs load/operate/store':
    /^(?:div|idiv|mul|imul)$/.test(op)?'implicit operands/results differ from x86':
    'similar operation; flag updates and operand forms may differ')
  if(op==='xchg')return idea(anyMem?'LDXR/STXR loop':'MOV via temp','memory exchange may need atomic operations')
  if(op==='sete'||op==='setz')return idea('CSET EQ','write 1 or 0 from condition flags')
  if(op.startsWith('set')&&cc[op.slice(3)]&&!cc[op.slice(3)].endsWith('?'))return idea('CSET '+cc[op.slice(3)],'write 1 or 0 from condition flags')
  if(op.startsWith('cmov')&&cc[op.slice(4)]&&!cc[op.slice(4)].endsWith('?'))return idea('CSEL '+cc[op.slice(4)],'conditional register select; operand order differs')
  if(op.startsWith('j')&&cc[op.slice(1)]&&!cc[op.slice(1)].endsWith('?'))return idea('B.'+cc[op.slice(1)],'conditional branch; depends on prior flag-setting instruction')
  if(op==='movss'||op==='movsd'||op==='movaps'||op==='movups')return idea(memDst?'STR':memSrc?'LDR':'FMOV / MOV','floating-point/vector move; lane widths differ')
  if(op==='addss'||op==='addsd')return idea('FADD','scalar floating-point add')
  if(op==='subss'||op==='subsd')return idea('FSUB','scalar floating-point subtract')
  if(op==='mulss'||op==='mulsd')return idea('FMUL','scalar floating-point multiply')
  if(op==='divss'||op==='divsd')return idea('FDIV','scalar floating-point divide')
  if(op==='ucomiss'||op==='ucomisd')return idea('FCMP','floating-point comparison; flags/NaN behavior differ')
  return null
}
