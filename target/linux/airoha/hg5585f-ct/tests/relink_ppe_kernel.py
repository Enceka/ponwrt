"""Relink a pinned RAM kernel with replacement PPE/Ethernet objects and frozen initramfs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time


BASELINE_IMAGE = '9cedd8caf163949f61d0e49fb5a1e1510b7dfaaf2bb114a76b27e2aeb6642ef1'
INITRAMFS = 'e453c63cea005b2efe809ddf83f6001ae7099d00a6995d7f539fda22b677d190'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def saved_command(path):
    return path.read_text().splitlines()[0].split(' := ', 1)[1]


def run(args):
    kernel = args.kernel.resolve()
    output = args.output.resolve()
    baseline = (kernel / 'arch/arm64/boot/Image').read_bytes()
    initramfs = (kernel / 'usr/initramfs_data.cpio').read_bytes()
    if digest(baseline) != BASELINE_IMAGE or digest(initramfs) != INITRAMFS:
        raise ValueError('kernel Image and initramfs must match the pinned recovery build')
    replacements = {'airoha_ppe.o': args.ppe_object.resolve().read_bytes()}
    if args.eth_object:
        replacements['airoha_eth.o'] = args.eth_object.resolve().read_bytes()
    for name, data in replacements.items():
        if (data[:6] != b'\x7fELF\x02\x01' or data[16:20] != b'\x01\x00\xb7\x00'):
            raise ValueError(f'expected a little-endian AArch64 relocatable object: {name}')
    object_paths = {name: kernel / 'drivers/net/ethernet/airoha' / name
                    for name in replacements}
    link = shlex.split(saved_command(kernel / '.vmlinux.unstripped.cmd').split(';', 1)[0])
    if link[0] != 'scripts/link-vmlinux.sh' or len(link) != 5 or not link[1].endswith('ld'):
        raise ValueError('unexpected saved kernel link command')
    prefix = link[1][:-2]
    generated = []
    for label in ('baseline', 'candidate'):
        generated.extend(kernel / name for name in
                         (f'vmlinux.ppe-{label}', f'.vmlinux.ppe-{label}.d'))
    if any(path.exists() for path in generated):
        raise ValueError('a previous PPE relink still owns its temporary output names')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    env = os.environ.copy()
    env.update(PATH=str(args.toolchain.resolve()) + os.pathsep + env['PATH'],
               MAKE='true', srctree='.', objtree='.', SRCARCH='arm64',
               CONFIG_SHELL='/bin/sh', CC=prefix + 'gcc', NM=prefix + 'nm',
               OBJCOPY=prefix + 'objcopy', KBUILD_LDS='arch/arm64/kernel/vmlinux.lds',
               KBUILD_VMLINUX_LIBS='', NOSTDINC_FLAGS='-nostdinc',
               KBUILD_CPPFLAGS='-D__KERNEL__ -D__ASSEMBLY__',
               KBUILD_AFLAGS='-fno-PIE -mlittle-endian -mabi=lp64',
               LINUXINCLUDE='-I./arch/arm64/include -I./arch/arm64/include/generated '
               '-I./include -I./arch/arm64/include/uapi '
               '-I./arch/arm64/include/generated/uapi -I./include/uapi '
               '-I./include/generated/uapi -include ./include/linux/kconfig.h')
    protected = [*object_paths.values(), kernel / 'System.map', kernel / 'vmlinux.map',
                 kernel / '.tmp_vmlinux.nm-sort'] + list(kernel.glob('.tmp_vmlinux[0-9]*'))
    protected = list(dict.fromkeys(protected))
    before = {path: digest(path.read_bytes()) for path in protected if path.exists()}
    fixed = {name: digest((kernel / name).read_bytes()) for name in
             ('.config', 'arch/arm64/boot/Image', 'usr/initramfs_data.cpio',
              'usr/initramfs_data.o', 'init/version-timestamp.o')}
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='ppe-relink-backup-') as temporary:
        backups = {}
        for index, path in enumerate(protected):
            if path.exists():
                backup = Path(temporary) / str(index)
                shutil.copy2(path, backup)
                backups[path] = backup
        try:
            with (output / 'relink.log').open('w') as log:
                for label in ('baseline', 'candidate'):
                    print(f'relinking {label}', flush=True)
                    if label == 'candidate':
                        for name, data in replacements.items():
                            object_paths[name].write_bytes(data)
                    name = f'vmlinux.ppe-{label}'
                    command = link[:-1] + [name]
                    subprocess.run(command, cwd=kernel, env=env, stdout=log,
                                   stderr=subprocess.STDOUT, check=True)
                    elf = output / f'vmlinux.{label}'
                    subprocess.run([prefix + 'objcopy', '--set-section-flags', '.modinfo=noload',
                                    name, str(elf)], cwd=kernel, env=env, check=True)
                    subprocess.run([prefix + 'objcopy', '--remove-section=.modinfo', '-w',
                                    "--strip-unneeded-symbol=__mod_device_table__*", str(elf)],
                                   cwd=kernel, env=env, check=True)
                    image = output / f'Image.{label}'
                    subprocess.run([prefix + 'objcopy', '-O', 'binary', '-R', '.note', '-R',
                                    '.note.gnu.build-id', '-R', '.comment', '-S', str(elf), str(image)],
                                   cwd=kernel, env=env, check=True)
                    data = image.read_bytes()
                    if label == 'baseline' and data != baseline:
                        raise ValueError('baseline relink differs from the pinned kernel Image')
                    if data.find(initramfs) < 0:
                        raise ValueError('relinked Image lost the original complete initramfs')
                    shutil.copy2(kernel / 'System.map', output / f'System.map.{label}')
        finally:
            current_temporary = list(kernel.glob('.tmp_vmlinux[0-9]*'))
            for path in dict.fromkeys(protected + current_temporary):
                if path in backups:
                    shutil.copy2(backups[path], path)
                elif path.exists():
                    path.unlink()
            for path in generated:
                if path.exists():
                    path.unlink()
    for path, checksum in before.items():
        if digest(path.read_bytes()) != checksum:
            raise ValueError(f'failed to restore {path.name}')
    for name, checksum in fixed.items():
        if digest((kernel / name).read_bytes()) != checksum:
            raise ValueError(f'protected build input changed: {name}')
    candidate = (output / 'Image.candidate').read_bytes()
    manifest = dict(baseline_image_sha256=BASELINE_IMAGE, initramfs_sha256=INITRAMFS,
                    initramfs_size=len(initramfs), initramfs_offset=candidate.find(initramfs),
                    baseline_initramfs_offset=baseline.find(initramfs),
                    candidate_image_sha256=digest(candidate), candidate_image_size=len(candidate),
                    ppe_object_sha256=digest(replacements['airoha_ppe.o']),
                    replacement_objects={name: digest(data) for name, data in replacements.items()},
                    source_commit=args.source_commit,
                    baseline_relink_identical=True, initramfs_unchanged=True,
                    build_tree_restored=True, seconds=time.monotonic() - started)
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest, indent=2), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--toolchain', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--eth-object', type=Path)
    parser.add_argument('kernel', type=Path)
    parser.add_argument('ppe_object', type=Path)
    parser.add_argument('output', type=Path)
    run(parser.parse_args())
