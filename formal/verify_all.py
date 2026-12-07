#!/usr/bin/env python3
"""Strict TLC/Tamarin verifier. Never reports missing tools as success.
Usage: python formal/verify_all.py [--out DIR] [--timeout 900]
Environment: TLC_JAR=/path/to/tla2tools.jar or discover via ./formal/tools/tla2tools.jar
"""
import argparse, datetime, json, os, pathlib, re, shutil, subprocess, sys, uuid, hashlib
ROOT=pathlib.Path(__file__).resolve().parent

def execute(name, args, timeout, folder):
    try:
        # Each TLC process gets a distinct metadir to avoid same-second collisions.
        if name.startswith('tlc'):
            metadir=folder/(name+'_'+uuid.uuid4().hex)
            args=[*args[:4],'-metadir',str(metadir),*args[4:]]
        cp=subprocess.run(args,cwd=ROOT,capture_output=True,text=True,timeout=timeout)
        output=cp.stdout+'\n'+cp.stderr
        (folder/(name+'.log')).write_text('$ '+' '.join(args)+'\n\n'+output)
        if name.startswith('tlc'):
            matched=('Model checking completed. No error has been found.' in output
                     or 'Model checking completed. No error has been found' in output)
            passed=cp.returncode==0 and matched and 'Error:' not in output
        elif name.startswith('tamarin'):
            # Explicitly check all five named lemmas, not just process exit.
            lemmas=(['admission_has_submission','execution_has_admission',
                    'admission_injective_per_nonce','execution_single_use',
                    'executable_trace_exists'] if name=='tamarin' else
                    ['admission_has_submission','execution_has_admission',
                    'execution_single_use','no_execution_after_revocation',
                    'revocation_trace_exists','legitimate_execution_exists'])
            verdicts={l:bool(re.search(r'(?m)^\s*'+re.escape(l)+r'\s*\([^\n)]*\)\s*:\s*verified\b',output)) for l in lemmas}
            passed=cp.returncode==0 and all(verdicts.values())
        else: passed=cp.returncode==0
        return {'status':'passed' if passed else 'failed','returncode':cp.returncode,
                'command':args,'log':name+'.log',**({'lemmas':verdicts} if name=='tamarin' else {})}
    except FileNotFoundError:
        return {'status':'missing_tool','command':args}
    except subprocess.TimeoutExpired as e:
        (folder/(name+'.log')).write_text('TIMEOUT\n'+str(e.stdout)+'\n'+str(e.stderr))
        return {'status':'timeout','command':args,'log':name+'.log'}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--out',default='results/formal_v4')
    ap.add_argument('--timeout',type=int,default=900)
    ap.add_argument('--memory-gb',type=float,default=10.0,help='Hard Tamarin revocation RAM cap')
    a=ap.parse_args()
    folder=pathlib.Path(a.out).resolve();folder.mkdir(parents=True,exist_ok=True)
    java=shutil.which('java')
    jar=os.environ.get('TLC_JAR')
    if not jar:
        for p in [ROOT/'tools/tla2tools.jar',ROOT/'tools/tlc.jar',ROOT/'tla2tools.jar']:
            if p.exists():jar=str(p);break
    results={'created_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
             'warning':'Protocol abstraction != computational security proof', 'checks':{}}
    if java and jar and pathlib.Path(jar).is_file():
        for name,cfg in [('tlc_mixed','AegisUProtocol.cfg'),('tlc_invalid','AegisUProtocol_AuthFail.cfg'),('tlc_allsigned','AegisUProtocol_AllSigned.cfg'),('tlc_invalid_membership','AegisUProtocol_InvalidMembership.cfg')]:
            results['checks'][name]=execute(name,[java,'-cp',jar,'tlc2.TLC',
                  '-workers','1','-config',cfg,'AegisUProtocol.tla'],a.timeout,folder)
    else:
        for name in ('tlc_mixed','tlc_invalid','tlc_allsigned','tlc_invalid_membership'):
            results['checks'][name]={'status':'missing_tool','detail':'Requires Java and TLC_JAR pointing to tla2tools.jar'}
    tamarin=shutil.which('tamarin-prover')
    if tamarin:
        results['checks']['tamarin']=execute('tamarin',[tamarin,'--prove',
            '--heuristic=s','AegisUProtocol.spthy'],a.timeout,folder)
        # Run the optimized revocation theory lemma-by-lemma with a hard memory
        # limit; do not launch the legacy unbounded theory as one long process.
        diag_out=folder/'revocation_diagnostic'
        command=[sys.executable,str(ROOT/'diagnose_revocation.py'),
                 '--timeout',str(a.timeout),'--memory-gb',str(a.memory_gb),
                 '--out',str(diag_out)]
        cp=subprocess.run(command,cwd=ROOT,capture_output=True,text=True)
        (folder/'tamarin_revocation.log').write_text('$ '+' '.join(command)+'\n\n'+cp.stdout+'\n'+cp.stderr)
        summary_file=diag_out/'summary.json'
        diag=json.loads(summary_file.read_text()) if summary_file.is_file() else {}
        ok=cp.returncode==0 and diag.get('complete',False) and all(
            entry.get('status')=='passed' for entry in diag.get('checks',{}).values())
        results['checks']['tamarin_revocation']={
            'status':'passed' if ok else 'incomplete',
            'returncode':cp.returncode,'command':command,
            'log':'tamarin_revocation.log',
            'summary':str(summary_file),
            'lemmas':{k:v.get('status') for k,v in diag.get('checks',{}).items()},
        }
    else:
        for name in ('tamarin','tamarin_revocation'):
            results['checks'][name]={'status':'missing_tool','detail':'Install tamarin-prover and its dependencies'}
    results['checks']['bounded']=execute('bounded',[sys.executable,'bounded_model.py'],a.timeout,folder)
    proof_inputs=['AegisUProtocol.tla','AegisUProtocol.cfg','AegisUProtocol_AuthFail.cfg',
                  'AegisUProtocol_AllSigned.cfg','AegisUProtocol_InvalidMembership.cfg','AegisUProtocol.spthy','AegisURevocation.spthy']
    results['model_sha256']={name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in proof_inputs}
    results['complete']=all(v['status']=='passed' for v in results['checks'].values())
    (folder/'verification_results.json').write_text(json.dumps(results,indent=2))
    print(json.dumps({k:v['status'] for k,v in results['checks'].items()},indent=2))
    print('COMPLETE' if results['complete'] else 'INCOMPLETE: see logs in '+str(folder))
    return 0 if results['complete'] else 2
if __name__=='__main__':sys.exit(main())
