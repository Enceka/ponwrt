#!/usr/bin/env python3
"""Run the prepared PPE bind path against synthetic Ethernet and WED frames."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def run(source):
    kernel = source.read_text()
    start = kernel.index('static u32 *airoha_ppe_bind_dscp(')
    end = kernel.index('static int\nairoha_ppe_foe_l2_flow_commit_entry', start)
    debug = source.with_name('airoha_ppe_debugfs.c').read_text()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        (path / 'bind.h').write_text(kernel[start:end] + debug[
            debug.index('static ssize_t preserve_ecn_write('):
            debug.index('static const struct file_operations preserve_ecn_fops')])
        binary = path / 'bind'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-Wall', '-Werror',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-I', folder,
                        str(Path(__file__).with_suffix('.c')), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='prepared airoha_ppe.c')
    run(**vars(parser.parse_args()))
