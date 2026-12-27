// GameShark constant-write codes for a scanned PS1 value (DuckStation re-applies them every frame, which
// also freezes the value). 8-bit: 30aaaaaa 00vv · 16-bit: 80aaaaaa vvvv · 32-bit: two 16-bit codes.
// Addresses may be KUSEG/KSEG0/KSEG1 and the 2 MiB mirrors; the code uses the 24-bit RAM offset.
const WIDTH_BY_TYPE = { 0: 1, 1: 1, 2: 2, 3: 4 };

export function ps1RamOffset(address) {
  const n = typeof address === 'number' ? address : Number.parseInt(String(address), 16);
  if (!Number.isInteger(n) || n < 0 || n > 0xFFFFFFFF) return null;
  if ((n >>> 29) !== 0 && (n >>> 29) !== 4 && (n >>> 29) !== 5) return null;
  const physical = n & 0x1FFFFFFF;
  return physical < 0x800000 ? physical % 0x200000 : null;
}

export function gamesharkCodes(address, value, type) {
  const width = WIDTH_BY_TYPE[type];
  if (!width) throw Error('GameShark codes need an 8, 16 or 32-bit integer value');
  const offset = ps1RamOffset(address);
  if (offset === null) throw Error('Only PlayStation main-RAM addresses can become GameShark codes');
  const text = String(value).trim();
  if (!/^\d+$/.test(text)) throw Error('Enter a whole number');
  const n = Number(text);
  if (!Number.isSafeInteger(n) || n >= 2 ** (width * 8)) throw Error(`Value does not fit ${width * 8} bits`);
  const hex = (v, digits) => v.toString(16).toUpperCase().padStart(digits, '0');
  const at = delta => hex(offset + delta, 6);
  if (width === 1) return [`30${at(0)} 00${hex(n, 2)}`];
  if (width === 2) return [`80${at(0)} ${hex(n, 4)}`];
  return [`80${at(0)} ${hex(n & 0xFFFF, 4)}`, `80${at(2)} ${hex(n >>> 16, 4)}`];
}
