"""Training-record registrations bound to exact sample indices and serialized inputs.

The provider is trusted to register the samples actually used in fitting.
This module never infers membership by neural-network behavior.
"""
import hashlib, os, sqlite3, time
import numpy as np
import torch
from .security import (AegisU, Keyring, gen_keypair, canonical, digest, b64,
                       AdmissionError)

def encode_example(x,y):
    a=x.detach().contiguous().cpu().numpy()
    return canonical({'shape':list(a.shape),'dtype':str(a.dtype),'y':int(y),
                      'tensor_sha256':hashlib.sha256(a.tobytes()).hexdigest()})

def register_training_samples(db_path, dataset, model_id, version, max_records=512):
    """Register subset (or all if max_records=0) with one transaction.

    Returns gateway, signing credentials, registered IDs and coverage.
    Each sample belongs to an emulated principal determined by sample ID.
    """
    authority,pk=gen_keypair();gateway=AegisU(str(db_path),Keyring(authority,pk))
    keys={};nprincipals=8
    for i in range(nprincipals):
        key,pub=gen_keypair();name=f'user_{i}';gateway.register_principal(name,pub);keys[name]=key
    n=len(dataset)
    positions=np.arange(n) if not max_records else np.linspace(0,n-1,min(n,max_records),dtype=np.int64)
    ids=[];start=time.perf_counter()
    with gateway._db() as db:
        db.execute('BEGIN IMMEDIATE')
        for position in positions:
            x,y,sample_id=dataset[int(position)]
            sample_id=int(sample_id);owner=f'user_{sample_id%nprincipals}'
            data=encode_example(x,y)
            salt=os.urandom(32)
            commitment=digest(canonical({'record_id':str(sample_id),'data_hash':digest(data),'salt':b64(salt)}))
            db.execute('INSERT INTO records VALUES (?,?,?,?,?)',(model_id,version,str(sample_id),commitment,owner))
            db.execute('INSERT INTO permissions VALUES (?,?,?,?,1,1)',(model_id,version,str(sample_id),owner))
            ids.append(sample_id)
        db.commit()
    gateway.seal_snapshot(model_id,version)
    return gateway,keys,ids,{'registered':len(ids),'train_total':n,
        'coverage':len(ids)/n,'registration_seconds':time.perf_counter()-start}

def admit_and_consume(gateway,keys,model,version,record_id):
    owner=f'user_{int(record_id)%8}'
    witness=gateway.get_membership_witness(model,version,str(record_id))
    req=gateway.create_request(keys[owner],owner,model,version,str(record_id),
                               gateway.get_epoch(model,version,str(record_id),owner))
    start=time.perf_counter();cert=gateway.admit(req,witness)
    latency=time.perf_counter()-start
    # This is a simulated execution authorization event, not GPU unlearning.
    gateway.execute(cert)
    return {'job_id':cert['payload']['job_id'],'admission_seconds':latency,
            'certificate':cert,'record_id':record_id}
