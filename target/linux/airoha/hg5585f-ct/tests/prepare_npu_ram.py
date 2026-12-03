"""Attach an early NPU firmware test payload to an existing recovery kernel."""

import argparse
import hashlib
import json
import lzma
import os
import stat
import struct
import sys
import zlib
from pathlib import Path


RECOVERY_SHA256 = '2b6c25629c2aeced9693b18bd6c762ca080b31f91428e3ecd48e66a9e7bc7102'
FIRMWARE_HASHES = {
    '1647724e5886faec6aae0dd721fc537043900e8cd54a0edab032cd91abc52426',
    'c2ac0920cf8ba5cf9a3168335ab0557d04cf83afc5090b40afaff207c3140339',
}
FIRMWARE_NAME = 'airoha/mt7916-npu-ram-test.bin'
RAM_LOCAL = b'''#!/bin/sh
/etc/init.d/dnsmasq stop
config=$(ls /var/etc/dnsmasq.conf.* | head -1)
test -n "$config" && /usr/sbin/dnsmasq -C "$config" -x /var/run/dnsmasq/npu-ram.pid
exit 0
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive_files(members):
    output = bytearray()
    for inode, (name, mode, data) in enumerate(members + [('TRAILER!!!', 0, b'')], 1):
        encoded_name = name.encode() + b'\0'
        fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0,
                  len(encoded_name), 0)
        output.extend(b'070701' + b''.join(f'{field:08x}'.encode() for field in fields))
        output.extend(encoded_name)
        output.extend(bytes(-len(output) % 4))
        output.extend(data)
        output.extend(bytes(-len(output) % 4))
    output.extend(bytes(-len(output) % 512))
    return bytes(output)


def replace_hashes(node):
    data = node.properties['data']
    for child in node.children:
        algorithm = child.properties['algo'].rstrip(b'\0').decode()
        child.properties['value'] = (struct.pack('>I', zlib.crc32(data))
                                     if algorithm == 'crc32'
                                     else hashlib.new(algorithm, data).digest())


def relinked_kernel(args, original):
    from relink_ppe_kernel import BASELINE_IMAGE, INITRAMFS

    manifest_data = args.kernel_manifest.read_bytes()
    manifest = json.loads(manifest_data)
    before = lzma.decompress(original)
    after = args.kernel_image.read_bytes()
    if (digest(before) != BASELINE_IMAGE or
            manifest.get('baseline_image_sha256') != BASELINE_IMAGE or
            manifest.get('initramfs_sha256') != INITRAMFS or
            not manifest.get('baseline_relink_identical') or
            not manifest.get('build_tree_restored') or
            not manifest.get('initramfs_unchanged')):
        raise ValueError('kernel relink must reproduce the pinned baseline and retain initramfs')
    if (digest(after) != manifest.get('candidate_image_sha256') or
            len(after) != manifest.get('candidate_image_size') or
            after[56:60] != b'ARM\x64' or len(after) > len(before) + 65536):
        raise ValueError('unexpected candidate ARM64 Image')
    original_offset = manifest['baseline_initramfs_offset']
    candidate_offset = manifest['initramfs_offset']
    size = manifest['initramfs_size']
    if (size <= 0 or original_offset < 0 or candidate_offset < 0 or
            original_offset + size > len(before) or candidate_offset + size > len(after)):
        raise ValueError('invalid initramfs bounds')
    initramfs = before[original_offset:original_offset + size]
    if (digest(initramfs) != INITRAMFS or
            after[candidate_offset:candidate_offset + size] != initramfs):
        raise ValueError('candidate changed the original complete initramfs')
    return lzma.compress(after, format=lzma.FORMAT_ALONE), dict(
        kernel_image_sha256=digest(after), initramfs_sha256=INITRAMFS,
        kernel_relink_manifest_sha256=digest(manifest_data),
        ppe_source_commit=manifest['source_commit'])


def prepare(args):
    sys.path.insert(0, str(args.image_library.resolve()))
    from tools import image

    source = args.recovery.read_bytes()
    if digest(source) != RECOVERY_SHA256:
        raise ValueError('unexpected recovery FIT; use the pinned existing kernel')
    firmware = args.firmware.read_bytes()
    if digest(firmware) not in FIRMWARE_HASHES:
        raise ValueError('unexpected NPU firmware checksum')
    eeprom = args.eeprom.read_bytes()
    if len(eeprom) != 4096 or eeprom[:2] != bytes.fromhex('1679'):
        raise ValueError('expected the board MT7916 EEPROM')
    mac = bytes.fromhex(args.mac.replace(':', ''))
    if len(mac) != 6 or mac[0] & 1 or not any(mac):
        raise ValueError('invalid board Ethernet MAC')
    fit = image.Fit(source)
    image.verify_fit_hashes(fit)
    images = fit.root.child('images')
    kernel = images.child('kernel-1').properties['data']
    original_kernel = kernel
    kernel_details = {}
    if getattr(args, 'kernel_image', None):
        if images.child('kernel-1').properties['compression'] != b'lzma\0':
            raise ValueError('the pinned kernel must use LZMA compression')
        kernel, kernel_details = relinked_kernel(args, kernel)
        images.child('kernel-1').properties['data'] = kernel
        replace_hashes(images.child('kernel-1'))
    fdt = images.child('fdt-1')
    tree = image.Fit(fdt.properties['data'])
    chosen = tree.root.child('chosen')
    chosen.properties.pop('rootdisk', None)
    chosen.properties.pop('bootargs-append', None)
    chosen.properties['bootargs'] = b'console=ttyS0,115200 earlycon rdinit=/sbin/init\0'
    soc = tree.root.child('soc')
    nand_nodes = [node for node in soc.children
                  if node.name.startswith('nand-controller@') or
                  b'airoha,en7581-nand-ecc\0' in node.properties.get('compatible', b'')]
    if len(nand_nodes) != 2:
        raise ValueError('unexpected NAND/ECC topology')
    for node in nand_nodes:
        node.properties['status'] = b'disabled\0'
    eth = soc.child('ethernet@1fb50000')
    for node in eth.children:
        if node.properties.get('compatible') != b'airoha,eth-mac\0':
            continue
        node.properties.pop('nvmem-cells', None)
        node.properties.pop('nvmem-cell-names', None)
        node.properties['local-mac-address'] = mac
        if 'airoha,pon-data-path' in node.properties:
            node.properties['status'] = b'disabled\0'
    soc.child('ethernet@1fb64000').properties['status'] = b'disabled\0'
    wifi = soc.child('pcie@1fc20000').child('pcie@0,0').child('wifi@0,0')
    wifi.properties.pop('nvmem-cells', None)
    wifi.properties.pop('nvmem-cell-names', None)
    wifi.properties['mediatek,eeprom-data'] = eeprom
    npu = soc.child('npu@1e900000')
    npu.properties['firmware-name'] = (FIRMWARE_NAME.encode() + b'\0' +
                                      b'airoha/en7581_MT7916_npu_data.bin\0')
    fdt.properties['data'] = tree.encode()
    replace_hashes(fdt)

    members = []
    directories = set()
    regular = []
    for path in sorted(args.assets.rglob('*')):
        if path.is_symlink():
            raise ValueError(f'RAM assets must be regular files: {path}')
        if path.is_file():
            name = path.relative_to(args.assets).as_posix()
            if name.startswith('etc/') and name not in ('etc/rc.local', 'etc/npu-ram-test.json'):
                regular.append((name, stat.S_IFREG | 0o600, path.read_bytes()))
    if not any(name == 'etc/config/wireless' for name, mode, data in regular):
        raise ValueError('missing wireless test configuration')
    regular.append(('lib/firmware/' + FIRMWARE_NAME, stat.S_IFREG | 0o644, firmware))
    if args.mt7915_module:
        module = args.mt7915_module.read_bytes()
        if module[:6] != b'\x7fELF\x02\x01' or module[18:20] != b'\xb7\x00':
            raise ValueError('expected a little-endian AArch64 kernel module')
        regular.append(('lib/modules/6.18.60/mt7915e.ko', stat.S_IFREG | 0o644, module))
    regular.append(('etc/rc.local', stat.S_IFREG | 0o755, RAM_LOCAL))
    regular.append(('etc/npu-ram-test.json', stat.S_IFREG | 0o644,
                    json.dumps(dict(firmware_sha256=digest(firmware),
                                    kernel_sha256=digest(kernel))).encode()))
    for name, mode, data in regular:
        parent = Path(name).parent
        while parent != Path('.'):
            directories.add(parent.as_posix())
            parent = parent.parent
    for directory in sorted(directories, key=lambda value: (value.count('/'), value)):
        members.append((directory, stat.S_IFDIR | 0o755, b''))
    members.extend(regular)
    archive = archive_files(members)
    images.children.append(image.Node('ramdisk-1', {
        'description': b'NPU RAM validation attachment\0', 'type': b'ramdisk\0',
        'arch': b'arm64\0', 'os': b'linux\0', 'compression': b'none\0', 'data': archive,
    }, children=[image.Node('hash-1', {'algo': b'sha256\0',
                                       'value': hashlib.sha256(archive).digest()})]))
    configurations = fit.root.child('configurations')
    configuration = configurations.child(image.text(configurations.properties['default']))
    if 'ramdisk' in configuration.properties:
        raise ValueError('source already selects an external ramdisk')
    configuration.properties['ramdisk'] = b'ramdisk-1\0'
    output = fit.encode()
    checked = image.Fit(output)
    image.verify_fit_hashes(checked)
    if checked.root.child('images').child('kernel-1').properties['data'] != kernel:
        raise ValueError('prepared kernel does not match the checked input')
    descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(output)
    manifest = dict(recovery_sha256=digest(source), kernel_sha256=digest(kernel),
                    firmware_sha256=digest(firmware), eeprom_sha256=digest(eeprom),
                    ramdisk_sha256=digest(archive), fit_sha256=digest(output),
                    fit_size=len(output), nand_disabled=True,
                    kernel_unchanged=kernel == original_kernel, initramfs_unchanged=True,
                    **kernel_details)
    if args.mt7915_module:
        manifest['mt7915_module_sha256'] = digest(module)
    args.output.with_suffix('.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-library', type=Path, required=True)
    parser.add_argument('--assets', type=Path, required=True)
    parser.add_argument('--eeprom', type=Path, required=True)
    parser.add_argument('--mac', required=True)
    parser.add_argument('--mt7915-module', type=Path)
    parser.add_argument('--kernel-image', type=Path)
    parser.add_argument('--kernel-manifest', type=Path)
    parser.add_argument('recovery', type=Path)
    parser.add_argument('firmware', type=Path)
    parser.add_argument('output', type=Path)
    arguments = parser.parse_args()
    if bool(arguments.kernel_image) != bool(arguments.kernel_manifest):
        parser.error('--kernel-image and --kernel-manifest must be supplied together')
    prepare(arguments)
