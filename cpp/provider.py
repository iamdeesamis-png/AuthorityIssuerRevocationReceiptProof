"""Narrow OpenSSL adapter patterned after Repo32; test fixtures only by default."""
import shutil,subprocess,tempfile
from pathlib import Path
from .model import ALGORITHMS
class ProviderUnavailable(RuntimeError):pass
class OpenSSLProvider:
 def __init__(self,executable=None,timeout=5,fixture_root=None):
  self.executable=executable or shutil.which("openssl");self.timeout=timeout
  self.fixture_root=Path(fixture_root).resolve() if fixture_root else None
 def inventory(self):
  if not self.executable:return {"available":False,"reason":"OpenSSL CLI absent"}
  def run(args):
   try:return subprocess.run([self.executable,*args],capture_output=True,text=True,timeout=self.timeout,check=False)
   except Exception as e:raise ProviderUnavailable(type(e).__name__) from e
  v=run(["version"]);p=run(["list","-providers"]);a=run(["list","-signature-algorithms"])
  text=v.stdout+p.stdout+a.stdout
  return {"available":v.returncode==0 and p.returncode==0 and a.returncode==0,
   "version":v.stdout.strip(),"providers":p.stdout,
   "algorithms":{"Ed25519":"ED25519" in text.upper(),"ECDSA":"ECDSA" in text.upper()},
   "production_approved":False}
 def verify(self,algorithm,public_key,message,signature):
  if algorithm not in ALGORITHMS:return {"valid":False,"status":"BLOCK","reason":"algorithm not allowlisted"}
  if not self.executable:return {"valid":False,"status":"NOT_VERIFIED","reason":"OpenSSL unavailable"}
  pub=Path(public_key).resolve()
  if self.fixture_root is None or not pub.is_relative_to(self.fixture_root) or not pub.is_file():
   return {"valid":False,"status":"BLOCK","reason":"public key outside configured synthetic fixture root"}
  try:
   with tempfile.TemporaryDirectory(prefix="repo36-") as td:
    msg=Path(td)/"message";sig=Path(td)/"signature"
    msg.write_bytes(message);sig.write_bytes(signature)
    if algorithm=="Ed25519":args=["pkeyutl","-verify","-pubin","-inkey",str(pub),"-rawin","-in",str(msg),"-sigfile",str(sig)]
    else:args=["dgst","-sha256","-verify",str(pub),"-signature",str(sig),str(msg)]
    r=subprocess.run([self.executable,*args],capture_output=True,text=True,timeout=self.timeout,check=False)
    ok=r.returncode==0
    return {"valid":ok,"status":"PASS_SYNTHETIC_CRYPTO" if ok else "BLOCK",
     "reason":"signature verified" if ok else "signature verification failed","provider":"OpenSSL","production_assurance":False}
  except Exception as e:return {"valid":False,"status":"NOT_VERIFIED","reason":type(e).__name__}
