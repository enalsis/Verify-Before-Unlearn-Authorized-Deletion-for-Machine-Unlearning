"""Runnable anonymous-admission -> real PyTorch retraining -> gated publication demo.

Examples:
 PYTHONPATH=src:. python -m anonymous_extension.gpu_demo --dataset digits --epochs 1
 PYTHONPATH=src:. python -m anonymous_extension.gpu_demo --dataset cifar10 --download --device cuda --epochs 1
"""
import argparse
import json
import tempfile
from pathlib import Path
from aegisu_gpu.security import AegisU, Keyring, gen_keypair, sign
from aegisu_gpu.data import get_data
from .gateway import AnonymousGateway
from .issuer import PrivateRegistrar, create_private_request
from .proof import keypair
from .gpu_publication import AnonymousPublisher, PrivateGPUCoordinator


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--dataset',choices=['digits','mnist','fashion_mnist','cifar10','cifar100'],default='digits')
    ap.add_argument('--data-root',default='data')
    ap.add_argument('--download',action='store_true')
    ap.add_argument('--device',choices=['auto','cpu','cuda'],default='auto')
    ap.add_argument('--epochs',type=int,default=1)
    ap.add_argument('--batch-size',type=int,default=128)
    ap.add_argument('--max-train',type=int,default=0,
                    help='Cap demonstration training samples (0=all after exclusion)')
    ap.add_argument('--seed',type=int,default=42)
    ap.add_argument('--out',default='results/anonymous_gpu_publication')
    args=ap.parse_args()
    out=Path(args.out);out.mkdir(parents=True,exist_ok=True)
    train,val,test,classes,channels,size=get_data(args.dataset,args.data_root,args.seed,download=args.download)
    # The dataset's stable sample ID is resolved only by trusted registrar.
    sample_id=int(train[0][2]);record='private-train-record-'+str(sample_id)
    authority,authority_pub=gen_keypair();owner,owner_pub=gen_keypair()
    issuer_key,issuer_pub=gen_keypair();gateway_key,gateway_pub=gen_keypair()
    v6=AegisU(str(out/'trusted_legacy.db'),Keyring(authority,authority_pub))
    principal='private-owner@example.test'
    v6.register_principal(principal,owner_pub)
    v6.register_record('private-ml-model','v1',record,b'example-registered-input',principal)
    v6.seal_snapshot('private-ml-model','v1')
    gateway=AnonymousGateway(str(out/'anonymous_gateway.db'),issuer_pub,gateway_key,gateway_pub)
    registrar=PrivateRegistrar(v6,gateway,issuer_key,issuer_pub,str(out/'trusted_identity.db'))
    s,ephemeral_pub=keypair()
    challenge=registrar.begin_issue(principal,'private-ml-model','v1',record)
    cred=registrar.finish_issue(principal,challenge,sign(owner,challenge),ephemeral_pub,ttl=3600)
    req,pok=create_private_request(cred,s)
    cert=gateway.admit(cred,req,pok)
    publisher=AnonymousPublisher(gateway,out/'private_staged_artifacts')
    coordinator=PrivateGPUCoordinator(registrar,publisher)
    result=coordinator.run_exact_retraining(cert,train,val,
        {('private-ml-model','v1',record):sample_id},
        model_kind='cnn' if args.dataset=='digits' else 'resnet18',
        in_channels=channels,classes=classes,image_size=size,
        epochs=args.epochs,batch_size=args.batch_size,seed=args.seed,
        device=args.device,max_train=args.max_train or None)
    active=publisher.get_active()
    assert active and active['digest']==result['digest']
    # Worker/gateway/publication artifacts must not contain literal owner identity.
    for path in (out/'anonymous_gateway.db',out/'private_staged_artifacts'/ (result['digest']+'.pt')):
        raw=path.read_bytes()
        assert principal.encode() not in raw and record.encode() not in raw
    print(json.dumps(result,indent=2))
    (out/'public_summary.json').write_text(json.dumps(result,indent=2)+'\n')
    print('Published checkpoint verified through authorized database pointer.')
    print('Identity-to-record mapping remains in trusted registrar database.')

if __name__=='__main__':main()
