#!/usr/bin/env python3
"""Memory-bounded, per-lemma, fail-closed revocation proof runner.

Uses Linux RLIMIT_AS as a hard cap for Tamarin and its child processes.
On timeout kills the whole process group, preventing abandoned Maude workers.
All results require Tamarin's own `verified` marker. This is not a proof engine.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
LEMMAS = (
    'admission_has_submission',
    'execution_has_admission',
    'admission_injective_per_epoch',
    'execution_single_use',
    'no_execution_after_revocation',
    'revocation_trace_exists',
    'post_admission_revocation_exists',
    'execution_then_revocation_exists',
    'legitimate_execution_exists',
)

def run_lemma(executable, name, timeout, memory_gb, log):
    cmd = [executable, f'--prove={name}', '--heuristic=s', 'AegisURevocation.spthy']
    start = time.monotonic()
    mem_bytes = int(memory_gb * 1024 ** 3)

    def hard_limit():
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        # Clamp core dumps; a symbolic prover should not produce multi-GB core files.
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    with log.open('w', encoding='utf-8') as fh:
        fh.write('COMMAND: ' + ' '.join(cmd) + '\n')
        fh.write(f'RAM LIMIT (virtual address space): {memory_gb} GiB\n')
        fh.flush()
        try:
            process = subprocess.Popen(cmd, cwd=ROOT, stdout=fh,
                                       stderr=subprocess.STDOUT,
                                       start_new_session=True, preexec_fn=hard_limit)
        except (OSError, ValueError) as exc:
            fh.write(f'START ERROR: {exc}\n')
            return 'failed', 0, None, cmd
        try:
            exitcode = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            fh.write('\nTIMEOUT: not verified. Full process group terminated.\n')
            return 'timeout', time.monotonic() - start, None, cmd

    output = log.read_text(encoding='utf-8', errors='replace')
    # Tamarin outputs `lemma_name (all-traces): verified (N steps)` and
    # `lemma_name (exists-trace): verified (N steps)`.
    verified = bool(re.search(r'(?m)^\s*' + re.escape(name) +
                              r'\s*\([^\n)]*\)\s*:\s*verified\b', output))
    status = 'passed' if exitcode == 0 and verified else ('memory_limit' if exitcode in (-9, -6) or 'out of memory' in output.lower() else 'failed')
    return status, time.monotonic() - start, exitcode, cmd


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--timeout', type=int, default=360, help='Seconds per lemma')
    ap.add_argument('--memory-gb', type=float, default=10, help='Hard address-space cap per prover process')
    ap.add_argument('--out', default='results/formal_v6/revocation_diagnostic')
    ap.add_argument('--lemmas', nargs='+', choices=LEMMAS, default=list(LEMMAS))
    args = ap.parse_args()
    if args.memory_gb <= 0 or args.timeout <= 0:
        ap.error('timeout and memory-gb must be positive')
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    tamarin = shutil.which('tamarin-prover')
    maude = shutil.which('maude')
    theory = ROOT / 'AegisURevocation.spthy'
    results = {
        'timestamp_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'theory': theory.name, 'theory_sha256': hashlib.sha256(theory.read_bytes()).hexdigest(),
        'tamarin': tamarin, 'maude': maude,
        'timeout_seconds_per_lemma': args.timeout, 'memory_gb_per_process': args.memory_gb,
        'requested_lemmas': args.lemmas, 'checks': {},
    }
    for name in args.lemmas:
        path = out / f'{name}.log'
        if not tamarin or not maude:
            status, duration, code, cmd = 'missing_tool', 0, None, []
            path.write_text(f'tamarin-prover: {tamarin}\nmaude: {maude}\nMissing required executable.\n')
        else:
            status, duration, code, cmd = run_lemma(tamarin, name, args.timeout,
                                                     args.memory_gb, path)
        results['checks'][name] = dict(status=status, seconds=round(duration, 3),
                                        exit_code=code, command=cmd, log=str(path))
        results['complete'] = len(results['checks']) == len(LEMMAS) and all(
            x['status'] == 'passed' for x in results['checks'].values())
        (out / 'summary.json').write_text(json.dumps(results, indent=2) + '\n')
        print(f'{name}: {status} ({duration:.1f}s)', flush=True)
    print('COMPLETE' if results['complete'] else 'INCOMPLETE', flush=True)
    return 0 if results['complete'] else 2

if __name__ == '__main__':
    sys.exit(main())
