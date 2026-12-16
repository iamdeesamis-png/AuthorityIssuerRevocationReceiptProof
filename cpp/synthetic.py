import hashlib,subprocess,tempfile
from pathlib import Path
from .canonical import canonical,fingerprint
from .model import MAX_CRL_AGE,MAX_OCSP_AGE
from .provider import OpenSSLProvider
from .registry import validate_registry,verify_registry_signatures
from .delegation import verify_delegation_chain
from .revocation import validate_crl,validate_ocsp
from .receipts import ReceiptChain
from .live import evaluate
def fp(x):return hashlib.sha256(("REPO36-SYNTHETIC:"+x).encode()).hexdigest()
def _sign(private_key,algorithm,payload):
 with tempfile.TemporaryDirectory(prefix="repo36-sign-") as d:
  m=Path(d)/"message";s=Path(d)/"signature";m.write_bytes(payload)
  if algorithm=="Ed25519":args=["pkeyutl","-sign","-inkey",str(private_key),"-rawin","-in",str(m),"-out",str(s)]
  else:args=["dgst","-sha256","-sign",str(private_key),"-out",str(s),str(m)]
  subprocess.run(["openssl",*args],check=True,capture_output=True,timeout=5)
  return s.read_bytes().hex()
def _envelope(payload,private_key,algorithm,key_fp):
 signed={k:v for k,v in payload.items() if k not in ("signature_hex","signature_algorithm","signing_key_fingerprint")}
 return {"signature_algorithm":algorithm,"signing_key_fingerprint":key_fp,
  "signature_hex":_sign(private_key,algorithm,canonical(signed))}
def run_simulation(root):
 root=Path(root).resolve();keys=root/"fixtures"/"synthetic";receipts=root/"fixtures"/"synthetic"/"issuer-revocation-receipts.jsonl"
 if receipts.exists():receipts.unlink()
 now=1800000000
 root_pub=keys/"ed25519-test-public.pem";root_priv=keys/"ed25519-test-private.pem"
 child_pub=keys/"ecdsa-test-public.pem";child_priv=keys/"ecdsa-test-private.pem"
 root_key=fingerprint(root_pub.read_bytes());child_key=fingerprint(child_pub.read_bytes())
 root_issuer=fp("root-issuer");child_issuer=fp("delegated-issuer")
 root_record={"issuer_fingerprint":root_issuer,"key_fingerprint":root_key,"signature_algorithm":"Ed25519",
  "authority_scope":["ceremony.authority","certificate.issue","certificate.revoke","timestamp.issue"],
  "parent_issuer_fingerprint":None,"delegation_reference":"SYNTHETIC:root-delegation",
  "not_before":now-100,"not_after":now+10000,"status":"ACTIVE","supersedes_fingerprint":None,
  "superseded_by_fingerprint":None,"registry_evidence_reference":"SYNTHETIC:root-registry",
  "key_valid_from":now-100,"key_valid_until":now+10000}
 root_record["issuer_signature"]={"signature_algorithm":"Ed25519","signing_key_fingerprint":root_key,"signature_hex":_sign(root_priv,"Ed25519",canonical(root_record))}
 child_record={"issuer_fingerprint":child_issuer,"key_fingerprint":child_key,"signature_algorithm":"ECDSA-P256-SHA256",
  "authority_scope":["certificate.issue","certificate.revoke"],
  "parent_issuer_fingerprint":root_issuer,"delegation_reference":"SYNTHETIC:child-delegation",
  "not_before":now-100,"not_after":now+5000,"status":"ACTIVE","supersedes_fingerprint":None,
  "superseded_by_fingerprint":None,"registry_evidence_reference":"SYNTHETIC:child-registry",
  "key_valid_from":now-100,"key_valid_until":now+5000}
 child_record["issuer_signature"]={"signature_algorithm":"Ed25519","signing_key_fingerprint":root_key,"signature_hex":_sign(root_priv,"Ed25519",canonical(child_record))}
 registry={"schema":"AuthorityIssuerRegistry/1","root_of_authority_reference":"SYNTHETIC:root-of-authority",
  "root_of_authority_fingerprint":root_issuer,"issuers":[root_record,child_record]}
 reg=validate_registry(registry,now);sigs=verify_registry_signatures(registry,keys)
 delegation=verify_delegation_chain(registry,child_issuer,root_issuer)
 cert_fp=fp("synthetic-certificate")
 crl={"schema":"SignedCRL/1","issuer_fingerprint":child_issuer,"signing_key_fingerprint":child_key,
  "this_update":now-10,"next_update":now+MAX_CRL_AGE,"crl_number":1,"revoked":[],
  "signature_algorithm":"ECDSA-P256-SHA256"}
 crl.update(_envelope(crl,child_priv,"ECDSA-P256-SHA256",child_key))
 crl_result=validate_crl(crl,child_record,cert_fp,now,child_pub)
 ocsp={"schema":"SignedOCSPResponse/1","issuer_fingerprint":child_issuer,"certificate_fingerprint":cert_fp,
  "signing_key_fingerprint":child_key,"response_id":"SYNTHETIC:ocsp-response-1",
  "nonce":"SYNTHETIC:nonce-1","status":"GOOD","this_update":now-5,
  "next_update":now+MAX_OCSP_AGE,"produced_at":now-5,"signature_algorithm":"ECDSA-P256-SHA256"}
 ocsp.update(_envelope(ocsp,child_priv,"ECDSA-P256-SHA256",child_key))
 ocsp_result=validate_ocsp(ocsp,child_record,cert_fp,now,"SYNTHETIC:nonce-1",child_pub)
 chain=ReceiptChain(receipts)
 chain.append(child_issuer,"SYNTHETIC:repo35-authority-reference","SYNTHETIC:crl-evidence","GOOD",crl,True)
 chain.append(child_issuer,"SYNTHETIC:repo35-authority-reference","SYNTHETIC:ocsp-evidence","GOOD",ocsp,True)
 result={"schema":"SyntheticIssuerRevocationSimulation/1","synthetic":True,
  "issuer_registry":{"valid":reg["valid"],"issuer_count":reg["issuer_count"],"errors":reg["errors"]},
  "issuer_signatures":sigs,"delegation":delegation,"crl":crl_result,"ocsp":ocsp_result,
  "decision":"AUTHORITY_REVOCATION_VERIFIED" if reg["valid"] and sigs["valid"] and delegation["valid"] and crl_result["valid"] and ocsp_result["valid"] else "BLOCKED",
  "receipt_chain":chain.verify(),"production_effect":"NONE","ceremony_effect":"NONE",
  "production_trust":"BLOCKED_L0","warning":"Synthetic-only local credentials and signed evidence. Not real issuer trust, production key custody, external revocation or ceremony authorization."}
 return {"simulation":result,"live":evaluate()}
