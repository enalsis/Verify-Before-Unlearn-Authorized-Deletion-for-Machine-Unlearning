"""Run 100+ full authorization flows with private credential issuer and gateway."""
import argparse,csv,json,statistics,tempfile,time
from pathlib import Path
from aegisu_gpu.security import AegisU,Keyring,gen_keypair
from . import AnonymousGateway,PrivateRegistrar,create_private_request
from .proof import keypair
from aegisu_gpu.security import sign

def run(out,repetitions):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory() as tmp:
  p=Path(tmp);root,root_pub=gen_keypair();owner,owner_pub=gen_keypair()
  issuer_priv,issuer_pub=gen_keypair();gateway_priv,gateway_pub=gen_keypair()
  v6=AegisU(str(p/'legacy.db'),Keyring(root,root_pub))
  v6.register_principal('benchmark-owner@example.invalid',owner_pub)
  v6.register_record('m','v1','r',b'benchmark','benchmark-owner@example.invalid')
  v6.seal_snapshot('m','v1')
  gateway=AnonymousGateway(str(p/'gateway.db'),issuer_pub,gateway_priv,gateway_pub)
  issuer=PrivateRegistrar(v6,gateway,issuer_priv,issuer_pub,str(p/'private.db'))
  data=[]
  for i in range(repetitions):
   t0=time.perf_counter_ns();secret,ephem_pub=keypair()
   challenge=issuer.begin_issue('benchmark-owner@example.invalid','m','v1','r')
   cred=issuer.finish_issue('benchmark-owner@example.invalid',challenge,sign(owner,challenge),ephem_pub)
   t1=time.perf_counter_ns();req,proof=create_private_request(cred,secret)
   t2=time.perf_counter_ns();cert=gateway.admit(cred,req,proof)
   t3=time.perf_counter_ns();result=gateway.execute(cert)
   t4=time.perf_counter_ns()
   data.append({'iteration':i,'issuance_ms':(t1-t0)/1e6,'proof_ms':(t2-t1)/1e6,
                'admission_ms':(t3-t2)/1e6,'execution_check_ms':(t4-t3)/1e6,
                'credential_bytes':len(json.dumps(cred).encode()),
                'proof_bytes':len(json.dumps(proof).encode()),'executed':int(result.startswith('SIMULATED_'))})
 with (out/'anonymous_raw.csv').open('w',newline='') as f:
  w=csv.DictWriter(f,fieldnames=list(data[0]));w.writeheader();w.writerows(data)
 def metrics(k):
  d=[r[k] for r in data];return {'mean':statistics.mean(d),'median':statistics.median(d),
                                  'p95':sorted(d)[int(.95*(len(d)-1))]}
 summary={'repetitions':repetitions,'mode':'separate identity-holding registrar and anonymous gateway',
          'scope':'CPU credential issuance, Schnorr proof, local stateful admission, simulated execution',
          'measured':{k:metrics(k) for k in ('issuance_ms','proof_ms','admission_ms','execution_check_ms','credential_bytes','proof_bytes')},
          'successes':sum(d['executed'] for d in data)}
 (out/'anonymous_summary.json').write_text(json.dumps(summary,indent=2))
 print(json.dumps(summary,indent=2))

if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('--repetitions',type=int,default=100);ap.add_argument('--out',default='results/anonymous_extension');a=ap.parse_args()
 if a.repetitions<1:ap.error('repetitions must be >= 1')
 run(a.out,a.repetitions)
