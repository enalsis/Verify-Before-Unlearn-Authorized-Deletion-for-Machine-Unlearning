"""Lightweight identity-exposure and overhead evaluation; does NOT train a GPU model.

Run: PYTHONPATH=src:. python -m privacy_extension.benchmark --repetitions 100 --out results/privacy_extension
"""
import argparse
import csv
import json
import os
import statistics
import tempfile
import time
from pathlib import Path
from aegisu_gpu.security import AegisU, Keyring, gen_keypair
from .relay import PrivacyRelay


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--repetitions',type=int,default=100)
    parser.add_argument('--out',default='results/privacy_extension')
    args=parser.parse_args()
    if not 1 <= args.repetitions <= 20000:parser.error('repetitions must be in 1..20000')
    out=Path(args.out);out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='vbu-private-') as tmp:
        admin,admin_pub=gen_keypair();owner,owner_pub=gen_keypair()
        bridge_priv,bridge_pub=gen_keypair()
        gateway=AegisU(str(Path(tmp)/'legacy.db'),Keyring(admin,admin_pub))
        principal='private-owner@example.invalid'
        gateway.register_principal(principal,owner_pub)
        for i in range(args.repetitions):
            gateway.register_record('privacy-bench','v1',f'private-record-{i}',f'data-{i}'.encode(),principal)
        gateway.seal_snapshot('privacy-bench','v1')
        bridge=PrivacyRelay(gateway,str(Path(tmp)/'privacy.db'),os.urandom(32),bridge_priv,bridge_pub)
        rows=[]
        for i in range(args.repetitions):
            record=f'private-record-{i}'
            req=gateway.create_request(owner,principal,'privacy-bench','v1',record,1)
            witness=gateway.get_membership_witness('privacy-bench','v1',record)
            a=time.perf_counter_ns();token=bridge.issue(req,witness);b=time.perf_counter_ns()
            ok=PrivacyRelay.verify_worker(token,bridge_pub);c=time.perf_counter_ns()
            result=bridge.consume(token);d=time.perf_counter_ns()
            text=json.dumps(token)
            rows.append({
                'iteration':i,'issue_ms':(b-a)/1e6,'worker_verify_ms':(c-b)/1e6,
                'consume_ms':(d-c)/1e6,'public_credential_bytes':len(text.encode()),
                'worker_signature_valid':int(ok),'worker_identity_exposed':int(principal in text),
                'worker_record_exposed':int(record in text),'simulated_execute':int('SIMULATED' in result)
            })
    with (out/'privacy_raw.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=rows[0].keys());writer.writeheader();writer.writerows(rows)
    summary={
        'repetitions':args.repetitions,
        'scope':'trusted-relay identity minimization; worker credentials only; original V6 admission unchanged; simulated execution',
        'not_proved':['zero-knowledge anonymity','unlinkability against network observers','privacy from original gateway','actual GPU model publication'],
        'worker_identity_exposure_count':sum(r['worker_identity_exposed'] for r in rows),
        'worker_record_exposure_count':sum(r['worker_record_exposed'] for r in rows),
        'worker_valid_signatures_count':sum(r['worker_signature_valid'] for r in rows),
        'mean_public_credential_bytes':statistics.mean(r['public_credential_bytes'] for r in rows),
    }
    for field in ('issue_ms','worker_verify_ms','consume_ms'):
        vals=[r[field] for r in rows]
        summary[field]={'mean':statistics.mean(vals),'median':statistics.median(vals),
                        'p95':sorted(vals)[int(.95*(len(vals)-1))]}
    (out/'privacy_summary.json').write_text(json.dumps(summary,indent=2))
    print(json.dumps(summary,indent=2))

if __name__=='__main__':main()
