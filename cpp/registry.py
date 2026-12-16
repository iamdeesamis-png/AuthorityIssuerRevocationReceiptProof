from .model import REGISTRY_SCHEMA,ISSUER_STATES,ALGORITHMS,MAX_DELEGATION_DEPTH
from .privacy import valid_fp,valid_ref,privacy_errors
from .delegation import verify_delegation_chain
from .signatures import verify_signed_record
def validate_registry(registry,now):
 e=privacy_errors(registry)
 if not isinstance(registry,dict):return {"valid":False,"errors":["REGISTRY_NOT_OBJECT"]}
 if registry.get("schema")!=REGISTRY_SCHEMA:e.append("REGISTRY_SCHEMA_INVALID")
 if set(registry)!={"schema","root_of_authority_reference","root_of_authority_fingerprint","issuers"}:e.append("REGISTRY_FIELDS_INVALID")
 if not valid_ref(registry.get("root_of_authority_reference")):e.append("ROOT_AUTHORITY_REFERENCE_INVALID")
 root_fp=registry.get("root_of_authority_fingerprint")
 if not valid_fp(root_fp):e.append("ROOT_AUTHORITY_FINGERPRINT_INVALID")
 issuers=registry.get("issuers",[])
 if not isinstance(issuers,list):return {"valid":False,"errors":e+["ISSUERS_NOT_LIST"]}
 seen=set();by={}
 for x in issuers:
  if not isinstance(x,dict):e.append("ISSUER_RECORD_INVALID");continue
  fp=x.get("issuer_fingerprint")
  if not valid_fp(fp):e.append("ISSUER_FINGERPRINT_INVALID");continue
  if fp in seen:e.append("DUPLICATE_ISSUER_FINGERPRINT")
  seen.add(fp);by[fp]=x
  if set(x)!={"issuer_fingerprint","key_fingerprint","signature_algorithm","authority_scope","parent_issuer_fingerprint","delegation_reference","not_before","not_after","status","supersedes_fingerprint","superseded_by_fingerprint","registry_evidence_reference","key_valid_from","key_valid_until","issuer_signature"}:e.append("ISSUER_FIELDS_INVALID:"+fp)
  if not valid_fp(x.get("key_fingerprint")):e.append("ISSUER_KEY_FINGERPRINT_INVALID")
  if x.get("signature_algorithm") not in ALGORITHMS:e.append("ISSUER_SIGNATURE_ALGORITHM_INVALID")
  if not isinstance(x.get("authority_scope"),list) or not x.get("authority_scope"):e.append("ISSUER_SCOPE_EMPTY")
  if x.get("status") not in ISSUER_STATES:e.append("ISSUER_STATUS_INVALID")
  for k in ("not_before","not_after","key_valid_from","key_valid_until"):
   if not isinstance(x.get(k),int) or isinstance(x.get(k),bool):e.append("ISSUER_TIME_INVALID:"+k+":"+fp)
  if isinstance(x.get("not_before"),int) and x["not_before"]>now:e.append("ISSUER_NOT_YET_VALID")
  if isinstance(x.get("not_after"),int) and x["not_after"]<=now:e.append("ISSUER_EXPIRED")
  if isinstance(x.get("key_valid_from"),int) and x["key_valid_from"]>now:e.append("ISSUER_KEY_NOT_YET_VALID")
  if isinstance(x.get("key_valid_until"),int) and x["key_valid_until"]<=now:e.append("ISSUER_KEY_EXPIRED")
  if not valid_ref(x.get("registry_evidence_reference")):e.append("ISSUER_REGISTRY_EVIDENCE_MISSING")
  if not valid_ref(x.get("delegation_reference")):e.append("DELEGATION_REFERENCE_INVALID")
 key_fps=[x.get("key_fingerprint") for x in by.values()]
 if len(key_fps)!=len(set(key_fps)):e.append("ISSUER_KEY_REUSE_WITHOUT_ROTATION")
 for fp,x in by.items():
  parent=x.get("parent_issuer_fingerprint")
  if parent and parent not in by:e.append("PARENT_ISSUER_NOT_REGISTERED:"+fp)
  if x.get("status")=="SUPERSEDED":
   if not valid_fp(x.get("superseded_by_fingerprint")):e.append("SUPERSESSION_TARGET_MISSING")
   elif x["superseded_by_fingerprint"] not in by:e.append("SUPERSESSION_TARGET_NOT_REGISTERED")
  if x.get("supersedes_fingerprint") and x["supersedes_fingerprint"] not in by:e.append("SUPERSEDED_ISSUER_NOT_REGISTERED")
  if x.get("supersedes_fingerprint") in by:
   old=by[x["supersedes_fingerprint"]]
   if old.get("status")!="SUPERSEDED" or old.get("superseded_by_fingerprint")!=fp:e.append("KEY_ROTATION_SUPERSESSION_MISMATCH")
   if old.get("key_fingerprint")==x.get("key_fingerprint"):e.append("KEY_ROTATION_REUSED_KEY")
 # Cycle detection for every registered node.
 for fp in by:
  if by[fp].get("parent_issuer_fingerprint"):
   r=verify_delegation_chain(registry,fp,root_fp)
   e.extend(r["errors"])
 return {"valid":not e,"errors":list(dict.fromkeys(e)),"issuer_count":len(issuers),
  "delegation_depth_limit":MAX_DELEGATION_DEPTH}
def verify_registry_signatures(registry,key_dir,provider=None):
 from pathlib import Path
 from .canonical import canonical
 from .provider import OpenSSLProvider
 e=[];by={x.get("issuer_fingerprint"):x for x in registry.get("issuers",[]) if isinstance(x,dict)}
 root=registry.get("root_of_authority_fingerprint")
 root_dir=Path(key_dir).resolve();pvd=provider or OpenSSLProvider(fixture_root=root_dir)
 key_fps=[x.get("key_fingerprint") for x in by.values()]
 if len(key_fps)!=len(set(key_fps)):e.append("ISSUER_KEY_REUSE_WITHOUT_ROTATION")
 for fp,x in by.items():
  parent=x.get("parent_issuer_fingerprint") or root
  parent_record=by.get(parent)
  signing_fp=parent_record.get("key_fingerprint") if parent_record else None
  envelope=x.get("issuer_signature")
  if not isinstance(envelope,dict):e.append("ISSUER_SIGNATURE_MISSING:"+fp);continue
  if envelope.get("signing_key_fingerprint")!=signing_fp:e.append("ISSUER_SIGNATURE_WRONG_PARENT_KEY:"+fp);continue
  try:sig=bytes.fromhex(envelope.get("signature_hex",""))
  except (ValueError,TypeError):e.append("ISSUER_SIGNATURE_ENCODING_INVALID:"+fp);continue
  payload={k:v for k,v in x.items() if k!="issuer_signature"}
  key=root_dir/(str(signing_fp)+".pem")
  r=pvd.verify(envelope.get("signature_algorithm"),key,canonical(payload),sig)
  if not r.get("valid"):e.append("ISSUER_SIGNATURE_INVALID:"+fp)
 return {"valid":not e,"errors":e,"production_assurance":False}
