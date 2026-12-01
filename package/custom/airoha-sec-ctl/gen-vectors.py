#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extract the AES known-answer vectors used by airoha-sec-ctl.

The input is Linux crypto/testmgr.h. Selected entries are FIPS-197
appendix C (ECB), NIST SP 800-38A F.2 (CBC) and F.5 (CTR), and RFC 3686
test vectors 2, 5 and 8. testmgr.h lacks F.2.1 (CBC-AES128), so that entry is
listed here and every vector is re-derived with the host openssl command.

For authenc(hmac(sha256),cbc(aes)) the RFC 3602 case 2 key, IV and ESP-style
associated data come from hmac_sha256_aes_cbc_tv_temp; a 1 KiB message is
encrypted with openssl and tagged with Python's HMAC-SHA256, after the same
method reproduces the published case 2 output.
"""
import hashlib
import hmac
import re
import subprocess
import sys

SP800_38A_KEYS = {
    16: bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c'),
    24: bytes.fromhex('8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b'),
    32: bytes.fromhex('603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4'),
}
CBC128 = {
    'key': SP800_38A_KEYS[16], 'iv': bytes(range(16)),
    'ctext': bytes.fromhex('7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2'
                           '73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7'),
}
FIELD = re.compile(r'\.(key|iv|assoc|ptext|ctext)\s*=\s*((?:"(?:[^"\\]|\\.)*"(?:\s|/\*.*?\*/)*)+)', re.S)


def literal(text):
    out = bytearray()
    for part in re.findall(r'"((?:[^"\\]|\\.)*)"', text):
        index = 0
        while index < len(part):
            if part[index:index + 2] == '\\x':
                out.append(int(part[index + 2:index + 4], 16))
                index += 4
            elif part[index] == '\\':
                raise ValueError(f'unsupported escape in {part!r}')
            else:
                out.append(ord(part[index]))
                index += 1
    return bytes(out)


def template(source, name, kind='cipher_testvec'):
    start = source.index(f'{kind} {name}[] = {{')
    body = source[source.index('{', start) + 1:]
    body = re.sub(r'#else.*?#endif', '', body, flags=re.S)
    body = re.sub(r'#ifdef __LITTLE_ENDIAN', '', body)
    entries, depth, begin = [], 0, None
    for index, char in enumerate(body):
        if char == '{':
            depth += 1
            if depth == 1:
                begin = index
        elif char == '}':
            if depth == 0:
                break
            depth -= 1
            if depth == 0:
                entries.append({k: literal(v) for k, v in FIELD.findall(body[begin:index])})
    return entries


def sp800(entries, mode, extra=None):
    found = {16: extra} if extra else {}
    for entry in entries:
        key = entry.get('key', b'')
        if SP800_38A_KEYS.get(len(key)) == key and len(entry['ptext']) == 64:
            found.setdefault(len(key), entry)
    if sorted(found) != [16, 24, 32]:
        raise ValueError(f'missing SP 800-38A {mode} vectors')
    return [found[size] for size in (16, 24, 32)]


def openssl(cipher, key, iv, data):
    command = ['openssl', 'enc', f'-aes-{8 * len(key)}-{cipher}', '-K', key.hex(), '-nopad']
    if iv is not None:
        command += ['-iv', iv.hex()]
    return subprocess.run(command, input=data, stdout=subprocess.PIPE, check=True).stdout


def rfc3686_block(key, iv, data):
    counter = key[-4:] + iv + b'\0\0\0\1'
    return openssl('ctr', key[:-4], counter, data)


def authenc(key, iv, assoc, plain):
    enckeylen = int.from_bytes(key[4:8], 'big')
    if key[:4] != b'\x08\x00\x01\x00' or len(key) != 8 + 32 + enckeylen:
        raise ValueError('unexpected authenc key layout')
    auth, enc = key[8:40], key[40:]
    ct = openssl('cbc', enc, iv, plain)
    return ct + hmac.new(auth, assoc + ct, hashlib.sha256).digest()


def carray(name, data):
    rows = [', '.join(f'0x{b:02x}' for b in data[i:i + 12]) for i in range(0, len(data), 12)]
    return f'static const uint8_t {name}[{len(data)}] = {{\n\t' + ',\n\t'.join(rows) + ',\n};\n'


def main(path):
    source = open(path, encoding='utf-8', errors='strict').read()
    ecb = template(source, 'aes_tv_template')[:3]
    if [len(e['key']) for e in ecb] != [16, 24, 32] or any(
            e['key'] != bytes(range(len(e['key']))) or e['ptext'] != bytes.fromhex('00112233445566778899aabbccddeeff')
            for e in ecb):
        raise ValueError('missing FIPS-197 appendix C vectors')
    cbc = sp800(template(source, 'aes_cbc_tv_template'), 'CBC', CBC128)
    ctr = sp800(template(source, 'aes_ctr_tv_template'), 'CTR')
    rfc = [e for e in template(source, 'aes_ctr_rfc3686_tv_template') if len(e['ptext']) == 32][:3]
    if [len(e['key']) for e in rfc] != [20, 28, 36]:
        raise ValueError('missing RFC 3686 vectors 2, 5 and 8')
    plain = cbc[1]['ptext']
    cbc[0]['ptext'] = plain
    if any(e['ptext'] != plain for e in cbc + ctr):
        raise ValueError('SP 800-38A plaintext differs between modes')
    for e in ecb:
        assert openssl('ecb', e['key'], None, e['ptext']) == e['ctext']
    for e in cbc:
        assert openssl('cbc', e['key'], e['iv'], plain) == e['ctext']
    for e in ctr:
        assert openssl('ctr', e['key'], e['iv'], plain) == e['ctext']
    for e in rfc:
        assert rfc3686_block(e['key'], e['iv'], e['ptext']) == e['ctext']
    aead = template(source, 'hmac_sha256_aes_cbc_tv_temp', 'aead_testvec')[1]
    if len(aead['ptext']) != 32 or authenc(aead['key'], aead['iv'], aead['assoc'], aead['ptext']) != aead['ctext']:
        raise ValueError('RFC 3602 case 2 authenc vector does not reproduce')
    long_plain = hashlib.shake_256(b'airoha-sec-ctl authenc').digest(1024)
    long_ct = authenc(aead['key'], aead['iv'], aead['assoc'], long_plain)
    out = ['/* SPDX-License-Identifier: GPL-2.0-only */',
           '/* Generated by gen-vectors.py from Linux 6.18 crypto/testmgr.h. */',
           '#ifndef AIROHA_SEC_VECTORS_H', '#define AIROHA_SEC_VECTORS_H', '', '#include <stdint.h>', '']
    out.append(carray('sp800_plain', plain))
    out.append(carray('sp800_cbc_iv', cbc[0]['iv']))
    out.append(carray('sp800_ctr_iv', ctr[0]['iv']))
    out.append(carray('fips197_plain', ecb[0]['ptext']))
    for size, e in zip((128, 192, 256), ecb):
        out.append(carray(f'fips197_key{size}', e['key']))
        out.append(carray(f'fips197_ct{size}', e['ctext']))
    for size, e in zip((128, 192, 256), cbc):
        out.append(carray(f'sp800_key{size}', e['key']))
        out.append(carray(f'sp800_cbc{size}', e['ctext']))
    for size, e in zip((128, 192, 256), ctr):
        out.append(carray(f'sp800_ctr{size}', e['ctext']))
    for size, e in zip((128, 192, 256), rfc):
        out.append(carray(f'rfc3686_key{size}', e['key']))
        out.append(carray(f'rfc3686_iv{size}', e['iv']))
        out.append(carray(f'rfc3686_plain{size}', e['ptext']))
        out.append(carray(f'rfc3686_ct{size}', e['ctext']))
    out.append(carray('authenc_key', aead['key']))
    out.append(carray('authenc_iv', aead['iv']))
    out.append(carray('authenc_assoc', aead['assoc']))
    out.append(carray('authenc_rfc_plain', aead['ptext']))
    out.append(carray('authenc_rfc_ct', aead['ctext']))
    out.append(carray('authenc_long_plain', long_plain))
    out.append(carray('authenc_long_ct', long_ct))
    out += ['#endif', '']
    sys.stdout.write('\n'.join(out))


if __name__ == '__main__':
    main(sys.argv[1])
