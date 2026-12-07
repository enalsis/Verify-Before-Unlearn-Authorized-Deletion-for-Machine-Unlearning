"""Reproducible formal-tool inventory. Does NOT fake proofs or equate bounded checking with proofs."""
import datetime,json,os,shutil,subprocess,sys
from pathlib import Path
root=Path(__file__).resolve().parent
out=Path(sys.argv[1]) if len(sys.argv)>1 else root/'evidence.json'
out.parent.mkdir(parents=True,exist_ok=True)
results={'generated_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'checks':{}}

def check(name,command,timeout=120):
 try:
  x=subprocess.run(command,cwd=root,capture_output=True,text=True,timeout=timeout)
  results['checks'][name]={'status':'passed' if x.returncode==0 else 'failed',
    'returncode':x.returncode,'command':command,
    'stdout_tail':x.stdout[-8000:],'stderr_tail':x.stderr[-8000:]}
 except FileNotFoundError:
  results['checks'][name]={'status':'not_available','command':command}
 except subprocess.TimeoutExpired:
  results['checks'][name]={'status':'timeout','command':command}
check('bounded_python',[sys.executable,'bounded_model.py'])
if shutil.which('tamarin-prover'):
 check('tamarin_parse_and_prove',['tamarin-prover','--prove','AegisU_Auth.spthy'],600)
else: results['checks']['tamarin_parse_and_prove']={'status':'not_available','reason':'tamarin-prover not installed'}
# TLC requires a configured Java classpath; do not assume a jar or fake success.
tlcjar=os.environ.get('TLC_JAR')
if tlcjar and Path(tlcjar).exists() and shutil.which('java'):
 check('tlc_multi',['java','-cp',tlcjar,'tlc2.TLC','-config','AegisUMulti.cfg','AegisUMulti.tla'],600)
else: results['checks']['tlc_multi']={'status':'not_available','reason':'set TLC_JAR to your tlc.jar and install java'}
out.write_text(json.dumps(results,indent=2))
print(json.dumps({k:v['status'] for k,v in results['checks'].items()},indent=2))
