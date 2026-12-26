"""Compile the actual ACK budget and SQM reader against the shared audit ABI."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


def added_source(number):
    patches = Path(__file__).resolve().parents[4] / 'patches-6.18'
    patch, = patches.glob(f'999-{number}-*.patch')
    return '\n'.join(line[1:] for line in patch.read_text().splitlines()
                     if line.startswith('+') and not line.startswith('+++'))


def section(source, start, end):
    begin = source.index(start)
    return source[begin:source.index(end, begin)]


class WifiWindowTest(unittest.TestCase):
    def test_sqm_window(self):
        wifi = added_source(49)
        ppe = added_source(52)
        source = '\n'.join((
            section(ppe, 'static bool airoha_npu_wifi_sqm(', 'bool airoha_ppe_wifi_sqm('),
            section(wifi, '#define WF_STA_MAX', 'static unsigned int wifi_ack_en'),
            section(wifi, 'struct nf_wifi_rate {', 'static DEFINE_SPINLOCK(nf_wifi_ack_lock)'),
            section(wifi, 'static void wf_sample(', 'static u32 wf_window('),
        ))
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / 'wifi_window'
            (Path(folder) / 'wifi_window.h').write_text(source)
            subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O2', '-Wall',
                            '-Wextra', '-Werror', '-I', folder, str(Path(__file__).with_suffix('.c')),
                            '-o', str(binary)], check=True)
            subprocess.run([str(binary)], check=True)
