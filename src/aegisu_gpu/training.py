"""GPU-optimized reproducible PyTorch fitting and evaluation."""
from __future__ import annotations
import copy, time, random, os, uuid, gc
from pathlib import Path
import numpy as np
import torch
from torch.utils.data import DataLoader
from .models import build_model

def seed_all(seed, deterministic=False):
    random.seed(seed);np.random.seed(seed);torch.manual_seed(seed)
    if torch.cuda.is_available():torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.benchmark=not deterministic
    if deterministic:
        torch.backends.cudnn.deterministic=True
        torch.use_deterministic_algorithms(True, warn_only=True)

def device_config(requested='auto', tf32=True):
    device=torch.device('cuda' if requested=='auto' and torch.cuda.is_available() else
                        'cpu' if requested=='auto' else requested)
    if device.type=='cuda':
        torch.backends.cuda.matmul.allow_tf32=tf32
        torch.backends.cudnn.allow_tf32=tf32
        try: torch.set_float32_matmul_precision('high')
        except Exception: pass
    return device

def loader(ds,batch_size,workers,shuffle,device,seed):
    if workers<0 or workers>4:
        raise ValueError('workers must be between 0 and 4 for memory-safe research execution')
    generator=torch.Generator().manual_seed(seed)
    return DataLoader(ds,batch_size=batch_size,shuffle=shuffle,num_workers=workers,
        pin_memory=device.type=='cuda', persistent_workers=False,
        prefetch_factor=2 if workers>0 else None,
        generator=generator)

def build_learner(kind,in_ch,classes,size,device,channels_last):
    model=build_model(kind,in_ch,classes,size).to(device)
    if channels_last and device.type=='cuda':model=model.to(memory_format=torch.channels_last)
    return model

def _atomic_torch_save(obj, destination):
    destination=Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp=destination.with_name(destination.name+'.tmp.'+uuid.uuid4().hex)
    try:
        torch.save(obj,temp)
        os.replace(temp,destination)
    finally:
        if temp.exists():temp.unlink()

def fit(model,train_ds,val_ds,device,epochs=5,batch_size=128,lr=.001,workers=2,
        seed=42,amp=True,channels_last=True,weight_decay=1e-4,initial_state=None,
        checkpoint_path=None,resume=False,progress=False,stage='fit',checkpoint_every=1):
    if initial_state is not None:model.load_state_dict(copy.deepcopy(initial_state))
    train=loader(train_ds,batch_size,workers,True,device,seed)
    val=loader(val_ds,batch_size,workers,False,device,seed)
    optimizer=torch.optim.AdamW(model.parameters(),lr=lr,weight_decay=weight_decay)
    autocast_enabled=amp and device.type=='cuda'
    scaler=torch.amp.GradScaler('cuda',enabled=autocast_enabled)
    history=[];start=time.perf_counter(); first_epoch=0; prior_seconds=0.0
    checkpoint_file=Path(checkpoint_path) if checkpoint_path is not None else None
    if resume and checkpoint_file is not None and checkpoint_file.is_file():
        # Only locally generated checkpoint files should be loaded: torch.load
        # deserializes Python/pickle data. Never accept untrusted checkpoints.
        cp=torch.load(checkpoint_file,map_location='cpu',weights_only=False)
        expected={'epochs':epochs,'seed':seed,'batch_size':batch_size,'train_size':len(train_ds),
                  'val_size':len(val_ds),'lr':lr,'stage':stage}
        if cp.get('config')!=expected:
            raise RuntimeError(f'Checkpoint configuration mismatch for {stage}; do not reuse with changed arguments')
        model.load_state_dict(cp['model']);optimizer.load_state_dict(cp['optimizer'])
        # Optimizer state is restored on the device used by the current model.
        for state in optimizer.state.values():
            for key,val in state.items():
                if isinstance(val,torch.Tensor):state[key]=val.to(device)
        scaler.load_state_dict(cp['scaler'])
        train.generator.set_state(cp['loader_rng']);history=cp['history']
        first_epoch=int(cp['next_epoch']);prior_seconds=float(cp.get('elapsed_seconds',0.0))
        torch.set_rng_state(cp['torch_rng']);np.random.set_state(cp['numpy_rng'])
        random.setstate(cp['python_rng'])
        if device.type=='cuda' and cp.get('cuda_rng') is not None:
            torch.cuda.set_rng_state_all(cp['cuda_rng'])
        print(f'RESUMED stage={stage} epoch={first_epoch}/{epochs}',flush=True)
        del cp;gc.collect()
    config={'epochs':epochs,'seed':seed,'batch_size':batch_size,'train_size':len(train_ds),
            'val_size':len(val_ds),'lr':lr,'stage':stage}
    for epoch in range(first_epoch,epochs):
        epoch_start=time.perf_counter()
        model.train();total_loss=0.;n=0
        for x,y,_ in train:
            x=x.to(device,non_blocking=True);y=y.to(device,non_blocking=True)
            if channels_last and device.type=='cuda':x=x.contiguous(memory_format=torch.channels_last)
            optimizer.zero_grad(set_to_none=True)
            with torch.autocast(device_type=device.type,enabled=autocast_enabled):
                logits=model(x);loss=torch.nn.functional.cross_entropy(logits,y)
            scaler.scale(loss).backward();scaler.step(optimizer);scaler.update()
            n+=len(y);total_loss+=loss.item()*len(y)
        vm=evaluate(model,val,device,amp=amp,channels_last=channels_last)
        entry={'epoch':epoch+1,'train_loss':total_loss/max(n,1),'val_accuracy':vm['accuracy'],
               'val_loss':vm['loss'],'epoch_seconds':time.perf_counter()-epoch_start}
        history.append(entry)
        if progress:
            print(f'EPOCH stage={stage} {epoch+1}/{epochs} loss={entry["train_loss"]:.5f} '
                  f'val_acc={entry["val_accuracy"]:.4f} seconds={entry["epoch_seconds"]:.1f}',flush=True)
        if checkpoint_file is not None and ((epoch+1)%checkpoint_every==0 or epoch+1==epochs):
            payload={'config':config,'model':model.state_dict(),'optimizer':optimizer.state_dict(),
                     'scaler':scaler.state_dict(),'next_epoch':epoch+1,'history':history,
                     'elapsed_seconds':prior_seconds+time.perf_counter()-start,
                     'loader_rng':train.generator.get_state(),'torch_rng':torch.get_rng_state(),
                     'numpy_rng':np.random.get_state(),'python_rng':random.getstate(),
                     'cuda_rng':torch.cuda.get_rng_state_all() if device.type=='cuda' else None}
            _atomic_torch_save(payload,checkpoint_file)
    if device.type=='cuda':torch.cuda.synchronize()
    return history,prior_seconds+time.perf_counter()-start

@torch.no_grad()
def evaluate(model, data_or_loader, device, batch_size=256, workers=0,amp=True,channels_last=True):
    if isinstance(data_or_loader,DataLoader):dl=data_or_loader
    else:dl=loader(data_or_loader,batch_size,workers,False,device,42)
    model.eval();correct=0;n=0;loss_sum=0.;conf=[];labels=[]
    for x,y,_ in dl:
        x=x.to(device,non_blocking=True);y=y.to(device,non_blocking=True)
        if channels_last and device.type=='cuda':x=x.contiguous(memory_format=torch.channels_last)
        with torch.autocast(device_type=device.type,enabled=amp and device.type=='cuda'):
            logits=model(x);loss=torch.nn.functional.cross_entropy(logits.float(),y,reduction='sum')
        correct+=(logits.argmax(1)==y).sum().item();n+=len(y);loss_sum+=loss.item()
        conf.extend(torch.softmax(logits.float(),dim=-1).max(-1).values.cpu().tolist());labels.extend((logits.argmax(1)==y).cpu().tolist())
    return {'accuracy':correct/max(n,1),'loss':loss_sum/max(n,1),'n':n,'mean_confidence':float(np.mean(conf)) if conf else None}

@torch.no_grad()
def mean_probs(model, ds, device, batch_size=256):
    dl=loader(ds,batch_size,0,False,device,42);model.eval();result=[]
    for x,_,_ in dl:
        logits=model(x.to(device));result.append(torch.softmax(logits.float(),-1).cpu())
    return torch.cat(result) if result else torch.empty(0)
