"""Exercise the actual autorate meter dispatch and ownership-loss handling."""

from pathlib import Path
import os
import shlex
import subprocess
import tempfile
import unittest


class AutorateMeterTest(unittest.TestCase):
    def test_meter_dispatch(self):
        source = (Path(__file__).resolve().parents[5] /
                  'package/custom/sqm-npu/src/sqm-npu-autorate.c').read_text()
        function = source[source.index('static int write_qos_rate('):
                          source.index('static void sync_plcr_caps(')]
        harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
struct port_set { char names[8][32]; int tx_fds[8]; int count; bool switch_download; };
static uint32_t active_rate = 100000, requested;
static int read_error, write_error, switch_calls, qdma_calls;
static int sqm_qos_switch_rate(uint32_t *rate) { *rate = active_rate; return read_error; }
static int sqm_qos_switch_download(const char *port, uint32_t rate)
{ assert(!strcmp(port, "lan3")); requested = rate; switch_calls++; return write_error; }
static int sqm_qos_set_rate(const char *port, uint32_t rate)
{ assert(!strcmp(port, "lan3")); requested = rate; qdma_calls++; return write_error; }
''' + function + r'''
int main(void)
{
    struct port_set ports = { .names = { "lan3" }, .count = 1, .switch_download = true };
    assert(write_qos_rate(&ports, 85000, 100000, 100000, 35000, 105000) == 1);
    assert(requested == 85000 && switch_calls == 1 && qdma_calls == 0);
    assert(write_qos_rate(&ports, 101000, 100000, 100000, 35000, 105000) == 0);
    active_rate = 0;
    assert(write_qos_rate(&ports, 105000, 100000, 100000, 35000, 105000) == -1);
    assert(switch_calls == 1);
    active_rate = 100000; read_error = -1;
    assert(write_qos_rate(&ports, 105000, 100000, 100000, 35000, 105000) == -1);
    read_error = 0; write_error = -1;
    assert(write_qos_rate(&ports, 105000, 100000, 100000, 35000, 105000) == -1);
    ports.switch_download = false; write_error = 0;
    assert(write_qos_rate(&ports, 85000, 100000, 100000, 35000, 105000) == 1);
    assert(qdma_calls == 1 && switch_calls == 2);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'test.c').write_text(harness)
            subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                           ['-std=c11', '-Wall', '-Wextra', '-Werror',
                            str(directory / 'test.c'), '-o', str(directory / 'test')],
                           check=True)
            subprocess.run([str(directory / 'test')], check=True)


if __name__ == '__main__':
    unittest.main()
