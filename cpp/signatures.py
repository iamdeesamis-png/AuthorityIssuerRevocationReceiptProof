"""Signed-record envelope and Repo32 OpenSSL adapter integration."""
import binascii
from pathlib import Path
from .canonical import canonical
from .provider import OpenSSLProvider
def signed_payload(record):
 return {k:v for k,v in record.items() if k not in ("signature_hex","signature_algorithm","signing_key_fingerprint")}
def verify_signed_record(record,key_path,expected_key_fingerprint,algorithm=None,provider=None,fixture_root=None):
 if not isinstance(record,dict):return {"valid":False,"status":"BLOCK","errors":["SIGNED_RECORD_INVALID"]}
 errors=[]
 alg=algorithm or record.get("signature_algorithm")
 if alg not in ("Ed25519","ECDSA-P256-SHA256"):errors.append("SIGNATURE_ALGORITHM_NOT_ALLOWED")
 if record.get("signing_key_fingerprint")!=expected_key_fingerprint:errors.append("SIGNING_KEY_FINGERPRINT_MISMATCH")
 if not isinstance(record.get("signature_hex"),str):errors.append("SIGNATURE_MISSING")
 try:sig=bytes.fromhex(record.get("signature_hex",""))
 except (ValueError,binascii.Error):sig=b"";errors.append("SIGNATURE_ENCODING_INVALID")
 if errors:return {"valid":False,"status":"BLOCK","errors":errors}
 root=Path(fixture_root or Path(key_path).resolve().parent).resolve()
 p=provider or OpenSSLProvider(fixture_root=root)
 result=p.verify(alg,key_path,canonical(signed_payload(record)),sig)
 return {"valid":result["valid"],"status":result["status"],"errors":[] if result["valid"] else [result["reason"]],
  "provider":result.get("provider","OpenSSL"),"production_assurance":False}
