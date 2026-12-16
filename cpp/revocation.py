from .model import MAX_CRL_AGE,MAX_OCSP_AGE,MAX_CLOCK_SKEW,REASONS
from .privacy import valid_fp,valid_ref
from .signatures import verify_signed_record
def _issuer_errors(issuer,now):
 e=[]
 if issuer.get("status")!="ACTIVE":e.append("REVOCATION_ISSUER_NOT_ACTIVE")
 for k in ("not_before","not_after","key_valid_from","key_valid_until"):
  if not isinstance(issuer.get(k),int):e.append("REVOCATION_ISSUER_TIME_INVALID:"+k)
 if isinstance(issuer.get("not_before"),int) and issuer["not_before"]>now:e.append("REVOCATION_ISSUER_NOT_YET_VALID")
 if isinstance(issuer.get("not_after"),int) and issuer["not_after"]<=now:e.append("REVOCATION_ISSUER_EXPIRED")
 if isinstance(issuer.get("key_valid_from"),int) and issuer["key_valid_from"]>now:e.append("REVOCATION_SIGNING_KEY_NOT_YET_VALID")
 if isinstance(issuer.get("key_valid_until"),int) and issuer["key_valid_until"]<=now:e.append("REVOCATION_SIGNING_KEY_EXPIRED")
 return e
def _times(x,now,max_age):
 e=[]
 for k in ("this_update","next_update"):
  if not isinstance(x.get(k),int) or isinstance(x.get(k),bool):e.append("REVOCATION_TIME_INVALID:"+k)
 if isinstance(x.get("this_update"),int):
  if x["this_update"]>now+MAX_CLOCK_SKEW:e.append("REVOCATION_FROM_FUTURE")
  if now-x["this_update"]>max_age:e.append("REVOCATION_EVIDENCE_STALE")
 if isinstance(x.get("next_update"),int) and x["next_update"]<=now:e.append("REVOCATION_EVIDENCE_EXPIRED")
 if isinstance(x.get("this_update"),int) and isinstance(x.get("next_update"),int) and x["next_update"]<=x["this_update"]:e.append("REVOCATION_WINDOW_INVALID")
 return e
def validate_crl(record,issuer,certificate_fp,now,key_path,provider=None):
 e=[]
 if not isinstance(record,dict):return {"valid":False,"errors":["CRL_RECORD_INVALID"]}
 if record.get("schema")!="SignedCRL/1":e.append("CRL_SCHEMA_INVALID")
 e.extend(_issuer_errors(issuer,now))
 if not isinstance(record.get("crl_number"),int) or isinstance(record.get("crl_number"),bool) or record.get("crl_number",0)<1:e.append("CRL_NUMBER_INVALID")
 if record.get("issuer_fingerprint")!=issuer.get("issuer_fingerprint"):e.append("CRL_ISSUER_MISMATCH")
 if record.get("signing_key_fingerprint")!=issuer.get("key_fingerprint"):e.append("CRL_SIGNING_KEY_MISMATCH")
 e.extend(_times(record,now,MAX_CRL_AGE))
 revoked=record.get("revoked",[])
 if not isinstance(revoked,list):e.append("CRL_REVOKED_LIST_INVALID");revoked=[]
 seen_certs=set()
 for item in revoked:
  if not isinstance(item,dict) or not valid_fp(item.get("certificate_fingerprint")):e.append("CRL_ENTRY_INVALID");continue
  if item["certificate_fingerprint"] in seen_certs:e.append("CRL_DUPLICATE_CERTIFICATE_ENTRY")
  seen_certs.add(item["certificate_fingerprint"])
  if item.get("reason") not in REASONS:e.append("CRL_REASON_INVALID")
  if not isinstance(item.get("revocation_time"),int) or not isinstance(item.get("effective_time"),int):e.append("CRL_EFFECTIVE_TIME_INVALID")
 sig=verify_signed_record(record,key_path,issuer.get("key_fingerprint"),provider=provider)
 if not sig["valid"]:e.extend("CRL_SIGNATURE_"+x for x in sig["errors"])
 hit=next((x for x in revoked if isinstance(x,dict) and x.get("certificate_fingerprint")==certificate_fp),None)
 if hit:
  effective=hit.get("effective_time")
  e.append("CERTIFICATE_REVOKED" if isinstance(effective,int) and effective<=now else "REVOCATION_SCHEDULED_BLOCK")
 return {"valid":not e,"status":"REVOKED" if hit else ("GOOD" if not e else "NOT_VERIFIED"),
  "errors":list(dict.fromkeys(e)),"source":"SIGNED_CRL","signature_verified":sig["valid"],
  "freshness_window_seconds":MAX_CRL_AGE,"production_assurance":False}
def validate_ocsp(record,issuer,certificate_fp,now,expected_nonce,key_path,provider=None,seen_response_ids=None):
 e=[]
 if not isinstance(record,dict):return {"valid":False,"errors":["OCSP_RECORD_INVALID"]}
 if record.get("schema")!="SignedOCSPResponse/1":e.append("OCSP_SCHEMA_INVALID")
 e.extend(_issuer_errors(issuer,now))
 if not isinstance(record.get("produced_at"),int) or isinstance(record.get("produced_at"),bool):e.append("OCSP_PRODUCED_AT_INVALID")
 elif record["produced_at"]>now+MAX_CLOCK_SKEW:e.append("OCSP_PRODUCED_IN_FUTURE")
 elif now-record["produced_at"]>MAX_OCSP_AGE:e.append("OCSP_PRODUCED_RESPONSE_STALE")
 if record.get("issuer_fingerprint")!=issuer.get("issuer_fingerprint"):e.append("OCSP_ISSUER_MISMATCH")
 if record.get("certificate_fingerprint")!=certificate_fp:e.append("OCSP_CERTIFICATE_MISMATCH")
 if record.get("signing_key_fingerprint")!=issuer.get("key_fingerprint"):e.append("OCSP_SIGNING_KEY_MISMATCH")
 if record.get("nonce")!=expected_nonce:e.append("OCSP_NONCE_MISMATCH")
 rid=record.get("response_id")
 if not valid_ref(rid):e.append("OCSP_RESPONSE_ID_INVALID")
 if seen_response_ids is not None and rid in seen_response_ids:e.append("OCSP_RESPONSE_REPLAYED")
 e.extend(_times(record,now,MAX_OCSP_AGE))
 if record.get("status") not in ("GOOD","REVOKED","UNKNOWN"):e.append("OCSP_STATUS_INVALID")
 if record.get("status")=="REVOKED":
  if not isinstance(record.get("revocation_time"),int) or not isinstance(record.get("effective_time"),int):e.append("OCSP_EFFECTIVE_TIME_INVALID")
  elif record["effective_time"]<=now:e.append("CERTIFICATE_REVOKED")
  else:e.append("REVOCATION_SCHEDULED_BLOCK")
 sig=verify_signed_record(record,key_path,issuer.get("key_fingerprint"),provider=provider)
 if not sig["valid"]:e.extend("OCSP_SIGNATURE_"+x for x in sig["errors"])
 if record.get("status")=="UNKNOWN":e.append("OCSP_STATUS_UNKNOWN")
 return {"valid":not e,"status":record.get("status") if not e else "NOT_VERIFIED",
  "errors":list(dict.fromkeys(e)),"source":"SIGNED_OCSP","signature_verified":sig["valid"],
  "freshness_window_seconds":MAX_OCSP_AGE,"production_assurance":False}
