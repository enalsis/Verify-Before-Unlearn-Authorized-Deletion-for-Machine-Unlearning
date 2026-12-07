"""Educational Schnorr proof of possession over RFC 7919 ffdhe2048.

Uses a well-known 2048-bit safe-prime MODP group. This is a research prototype,
NOT a production anonymous-credential or unlinkability implementation. It proves
knowledge of a fresh secret exponent bound to an issuer-signed one-time credential.
"""
import hashlib
import secrets
from aegisu_gpu.security import canonical

P = int("ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617ad3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797abc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f619172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005c58ef1837d1683b2c6f34a26c1b2effa886b423861285c97ffffffffffffffff",16)
Q = (P - 1) // 2
G = 2
WIDTH = (P.bit_length()+7)//8

def _bytes(v): return v.to_bytes(WIDTH,'big')

def _hash_challenge(credential, request, commitment):
    h=hashlib.sha512(b'VBU-SCHNORR-POK-2026-v1\x00' + canonical(credential)
                     + b'\x00' + canonical(request) + b'\x00' + _bytes(commitment)).digest()
    return int.from_bytes(h,'big') % Q

def keypair():
    secret=secrets.randbelow(Q-1)+1
    public=pow(G,secret,P)
    return secret, format(public,'x')

def _valid_group(y):
    return isinstance(y,int) and 1 < y < P-1 and pow(y,Q,P)==1

def prove(secret,credential,request):
    if not (1 <= secret < Q): raise ValueError('invalid secret')
    y=int(credential['payload']['ephemeral_public'],16)
    if y!=pow(G,secret,P): raise ValueError('secret does not match credential')
    k=secrets.randbelow(Q-1)+1
    commitment=pow(G,k,P)
    c=_hash_challenge(credential,request,commitment)
    z=(k+c*secret)%Q
    return {'t':format(commitment,'x'),'z':format(z,'x')}

def verify(credential,request,proof):
    try:
        if set(proof)!={'t','z'}:return False
        if not isinstance(proof['t'],str) or not isinstance(proof['z'],str):return False
        if len(proof['t'])>WIDTH*2 or len(proof['z'])>WIDTH*2: return False
        t=int(proof['t'],16);z=int(proof['z'],16)
        y=int(credential['payload']['ephemeral_public'],16)
        if not _valid_group(y) or not _valid_group(t) or not (0 <= z < Q): return False
        c=_hash_challenge(credential,request,t)
        return pow(G,z,P)==(t*pow(y,c,P))%P
    except (ValueError,TypeError,KeyError,OverflowError): return False

assert P.bit_length()==2048 and pow(G,Q,P)==1
