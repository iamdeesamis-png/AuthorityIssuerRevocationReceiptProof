import json,hashlib
from pathlib import Path
from .canonical import canonical,digest
from .privacy import valid_fp,valid_ref
class ReceiptChain:
 def __init__(self,path):self.path=Path(path)
 def append(self,issuer_fp,authority_ref,revocation_ref,decision,evidence,synthetic=False):
  if not valid_fp(issuer_fp) or not valid_ref(authority_ref) or not valid_ref(revocation_ref):
   raise ValueError("issuer and Repo35/revocation evidence bindings must be fingerprints and opaque references")
  rows=self.path.read_text().splitlines() if self.path.exists() else []
  for line in rows:
   old=json.loads(line)
   if old.get("issuer_fingerprint")==issuer_fp and old.get("revocation_evidence_reference")==revocation_ref:
    raise ValueError("revocation evidence receipt replayed")
  prev=json.loads(rows[-1])["hash"] if rows else "0"*64
  x={"seq":len(rows)+1,"previous_hash":prev,"issuer_fingerprint":issuer_fp,
   "repo35_authority_reference":authority_ref,"revocation_evidence_reference":revocation_ref,
   "decision":decision,"evidence_digest":digest(evidence),"synthetic":bool(synthetic)}
  x["hash"]=hashlib.sha256(canonical(x)).hexdigest()
  self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f:f.write(canonical(x).decode()+"\n")
  return x
 def verify(self):
  prev="0"*64;n=0
  if not self.path.exists():return {"valid":True,"entries":0,"head":prev}
  for line in self.path.read_text().splitlines():
   x=json.loads(line);h=x.pop("hash")
   if x.get("seq")!=n+1 or x.get("previous_hash")!=prev:raise ValueError("receipt link invalid")
   if hashlib.sha256(canonical(x)).hexdigest()!=h:raise ValueError("receipt hash invalid")
   if not x.get("repo35_authority_reference") or not x.get("revocation_evidence_reference"):raise ValueError("receipt evidence reference missing")
   prev=h;n+=1
  return {"valid":True,"entries":n,"head":prev}
