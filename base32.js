// base32.js - RFC 4648 Base32 (A-Z, 2-7) with padding
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(input) {
  input = input.toUpperCase().replace(/=+$/, '').replace(/\s/g, '');
  const bits = [];
  for (let i = 0; i < input.length; i++) {
    const val = BASE32_ALPHABET.indexOf(input[i]);
    if (val === -1) throw new Error('Invalid base32 character');
    bits.push(...val.toString(2).padStart(5, '0').split('').map(Number));
  }
  const bytes = [];
  for (let i = 0; i + 7 < bits.length; i += 8) {
    const byte = parseInt(bits.slice(i, i + 8).join(''), 2);
    bytes.push(byte);
  }
  return new Uint8Array(bytes);
}

function base32Encode(buffer) {
  let bits = '';
  for (let i = 0; i < buffer.length; i++) {
    bits += buffer[i].toString(2).padStart(8, '0');
  }
  const padLength = (5 - (bits.length % 5)) % 5;
  bits += '0'.repeat(padLength);
  let output = '';
  for (let i = 0; i < bits.length; i += 5) {
    const chunk = bits.substring(i, i + 5);
    output += BASE32_ALPHABET[parseInt(chunk, 2)];
  }
  const padding = (8 - (output.length % 8)) % 8;
  output += '='.repeat(padding);
  return output;
}