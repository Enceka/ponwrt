#!/usr/bin/env python3
"""Exercise single-queue WRR programming and SQM readback against simulated QDMA."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def run(source):
    kernel = source.read_text()
    ppe = source.with_name('airoha_ppe.c').read_text()

    def section(start, end):
        begin = kernel.index(start)
        return kernel[begin:kernel.index(end, begin)]

    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        (path / 'weight_functions.h').write_text(''.join([
            ppe[ppe.index('#define AIROHA_SQM_GEN_OFFSET'):ppe.index('static void airoha_ppe_sqm_sync_work(')],
            section('static u16 airoha_dev_select_queue(', 'static u32 airoha_get_dsa_tag('),
            section('static int airoha_qdma_get_tx_queue_weight_raw(',
                    'static int airoha_qdma_set_chan_tx_sched_raw('),
            section('int airoha_npu_sqm_qos_write(', 'static int airoha_tc_matchall_act_validate('),
        ]))
        binary = path / 'weight'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-Wall', '-Werror',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-I', folder,
                        str(Path(__file__).with_suffix('.c')), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='prepared drivers/net/ethernet/airoha/airoha_eth.c')
    run(**vars(parser.parse_args()))
