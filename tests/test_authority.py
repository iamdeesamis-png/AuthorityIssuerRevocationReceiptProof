import hashlib,json,subprocess,tempfile,unittest
from pathlib import Path
from cpp.canonical import canonical,fingerprint
from cpp.model import MAX_CRL_AGE,MAX_OCSP_AGE
from cpp.provider import OpenSSLProvider
from cpp.signatures import verify_signed_record
from cpp.registry import validate_registry,verify_registry_signatures
from cpp.delegation import verify_delegation_chain
from cpp.revocation import validate_crl,validate_ocsp
from cpp.receipts import ReceiptChain
from cpp.synthetic import run_simulation,fp
from cpp.live import evaluate
ROOT=Path(__file__).resolve().parents[1];F=ROOT/"fixtures"/"synthetic";NOW=1800000000
EDPUB=F/"ed25519-test-public.pem";EDPRIV=F/"ed25519-test-private.pem"
ECPUB=F/"ecdsa-test-public.pem";ECPRIV=F/"ecdsa-test-private.pem"
EDFP=fingerprint(EDPUB.read_bytes());ECFP=fingerprint(ECPUB.read_bytes())
P=OpenSSLProvider(fixture_root=F)
def sign(data,key,alg):
 with tempfile.TemporaryDirectory() as d:
  m=Path(d)/"m";s=Path(d)/"s";m.write_bytes(data)
  args=["pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(m),"-out",str(s)] if alg=="Ed25519" else ["dgst","-sha256","-sign",str(key),"-out",str(s),str(m)]
  subprocess.run(["openssl",*args],check=True,capture_output=True,timeout=5)
  return s.read_bytes().hex()
def issuer_records(now=NOW):
 root={"issuer_fingerprint":fp("root"),"key_fingerprint":EDFP,"signature_algorithm":"Ed25519",
  "authority_scope":["cert.issue","cert.revoke","time.issue"],"parent_issuer_fingerprint":None,
  "delegation_reference":"SYNTHETIC:root-delegation","not_before":now-10,"not_after":now+10000,
  "status":"ACTIVE","supersedes_fingerprint":None,"superseded_by_fingerprint":None,
  "registry_evidence_reference":"SYNTHETIC:root-registry","key_valid_from":now-10,"key_valid_until":now+10000}
 child={"issuer_fingerprint":fp("child"),"key_fingerprint":ECFP,"signature_algorithm":"ECDSA-P256-SHA256",
  "authority_scope":["cert.issue","cert.revoke"],"parent_issuer_fingerprint":root["issuer_fingerprint"],
  "delegation_reference":"SYNTHETIC:child-delegation","not_before":now-10,"not_after":now+5000,
  "status":"ACTIVE","supersedes_fingerprint":None,"superseded_by_fingerprint":None,
  "registry_evidence_reference":"SYNTHETIC:child-registry","key_valid_from":now-10,"key_valid_until":now+5000}
 root["issuer_signature"]={"signature_algorithm":"Ed25519","signing_key_fingerprint":EDFP,"signature_hex":sign(canonical(root),EDPRIV,"Ed25519")}
 child["issuer_signature"]={"signature_algorithm":"Ed25519","signing_key_fingerprint":EDFP,"signature_hex":sign(canonical(child),EDPRIV,"Ed25519")}
 return root,child
def registry(now=NOW):
 root,child=issuer_records(now)
 return {"schema":"AuthorityIssuerRegistry/1","root_of_authority_reference":"SYNTHETIC:root-anchor",
  "root_of_authority_fingerprint":root["issuer_fingerprint"],"issuers":[root,child]}
def signed_crl(status="GOOD",now=NOW):
 child=registry()["issuers"][1]
 cert=fp("cert")
 revoked=[{"certificate_fingerprint":cert,"reason":"KEY_COMPROMISE","revocation_time":now-20,"effective_time":now-10}] if status=="REVOKED" else []
 x={"schema":"SignedCRL/1","issuer_fingerprint":child["issuer_fingerprint"],"signing_key_fingerprint":ECFP,
  "this_update":now-5,"next_update":now+MAX_CRL_AGE,"crl_number":1,"revoked":revoked,"signature_algorithm":"ECDSA-P256-SHA256"}
 x["signature_hex"]=sign(canonical({k:v for k,v in x.items() if k not in ("signature_hex","signature_algorithm","signing_key_fingerprint")}),ECPRIV,"ECDSA-P256-SHA256")
 return x,child,cert
def signed_ocsp(status="GOOD",now=NOW):
 child=registry()["issuers"][1];cert=fp("cert")
 x={"schema":"SignedOCSPResponse/1","issuer_fingerprint":child["issuer_fingerprint"],
  "certificate_fingerprint":cert,"signing_key_fingerprint":ECFP,
  "response_id":"SYNTHETIC:ocsp-1","nonce":"SYNTHETIC:nonce-1","status":status,
  "this_update":now-5,"next_update":now+MAX_OCSP_AGE,"produced_at":now-5,
  "signature_algorithm":"ECDSA-P256-SHA256"}
 if status=="REVOKED":x.update({"revocation_time":now-20,"effective_time":now-10})
 x["signature_hex"]=sign(canonical({k:v for k,v in x.items() if k not in ("signature_hex","signature_algorithm","signing_key_fingerprint")}),ECPRIV,"ECDSA-P256-SHA256")
 return x,child,cert
class AuthorityRevocationTests(unittest.TestCase):
 def test_openssl_provider_inventory(self):self.assertTrue(P.inventory()["available"])
 def test_ed25519_synthetic_signature_pass(self):
  payload={"record":"SYNTHETIC:issuer","epoch":1};r={"payload":payload,"signature_algorithm":"Ed25519","signing_key_fingerprint":EDFP,"signature_hex":sign(canonical({"payload":payload}),EDPRIV,"Ed25519")}
  self.assertTrue(verify_signed_record(r,EDPUB,EDFP,provider=P)["valid"])
 def test_ecdsa_synthetic_signature_pass(self):
  payload={"record":"SYNTHETIC:issuer","epoch":2};r={"payload":payload,"signature_algorithm":"ECDSA-P256-SHA256","signing_key_fingerprint":ECFP,"signature_hex":sign(canonical({"payload":payload}),ECPRIV,"ECDSA-P256-SHA256")}
  self.assertTrue(verify_signed_record(r,ECPUB,ECFP,provider=P)["valid"])
 def test_forged_signature_blocked(self):
  x,child,cert=signed_crl();x["signature_hex"]="00"+x["signature_hex"][2:]
  r=validate_crl(x,child,cert,NOW,ECPUB,provider=P);self.assertFalse(r["valid"])
 def test_wrong_key_signature_blocked(self):
  payload={"x":1};r={"payload":payload,"signature_algorithm":"Ed25519","signing_key_fingerprint":EDFP,"signature_hex":sign(canonical({"payload":payload}),EDPRIV,"Ed25519")}
  self.assertFalse(verify_signed_record(r,ECPUB,EDFP,provider=P)["valid"])
 def test_unknown_signature_algorithm_blocked(self):
  r=verify_signed_record({"signature_algorithm":"RSA","signing_key_fingerprint":EDFP,"signature_hex":"00"},EDPUB,EDFP,provider=P)
  self.assertFalse(r["valid"])
 def test_expired_issuer_key_blocked(self):
  x=registry();x["issuers"][1]["key_valid_until"]=NOW
  self.assertIn("ISSUER_KEY_EXPIRED",validate_registry(x,NOW)["errors"])
 def test_expired_issuer_certificate_blocked(self):
  x=registry();x["issuers"][1]["not_after"]=NOW
  self.assertIn("ISSUER_EXPIRED",validate_registry(x,NOW)["errors"])
 def test_registry_signatures_pass(self):
  x=registry();self.assertTrue(verify_registry_signatures(x,F)["valid"])
 def test_forged_issuer_signature_blocked(self):
  x=registry();sig=x["issuers"][1]["issuer_signature"]["signature_hex"]
  x["issuers"][1]["issuer_signature"]["signature_hex"]="00"+sig[2:]
  self.assertFalse(verify_registry_signatures(x,F)["valid"])
 def test_wrong_parent_key_blocked(self):
  x=registry();x["issuers"][1]["issuer_signature"]["signing_key_fingerprint"]=ECFP
  self.assertIn("ISSUER_SIGNATURE_WRONG_PARENT_KEY: "+x["issuers"][1]["issuer_fingerprint"],["ISSUER_SIGNATURE_WRONG_PARENT_KEY: "+e.split(":")[-1] for e in verify_registry_signatures(x,F)["errors"]])
 def test_delegation_narrowing_pass(self):
  x=registry();r=verify_delegation_chain(x,x["issuers"][1]["issuer_fingerprint"],x["root_of_authority_fingerprint"])
  self.assertTrue(r["valid"]);self.assertEqual(r["effective_scope"],["cert.issue","cert.revoke"])
 def test_scope_escalation_blocked(self):
  x=registry();x["issuers"][1]["authority_scope"].append("root.admin")
  self.assertIn("DELEGATION_SCOPE_ESCALATION",validate_registry(x,NOW)["errors"])
 def test_delegation_cycle_blocked(self):
  x=registry();a,b=x["issuers"];a["parent_issuer_fingerprint"]=b["issuer_fingerprint"]
  b["parent_issuer_fingerprint"]=a["issuer_fingerprint"]
  r=verify_delegation_chain(x,b["issuer_fingerprint"],x["root_of_authority_fingerprint"])
  self.assertIn("DELEGATION_CYCLE",r["errors"])
 def test_delegation_depth_limit(self):
  x=registry();root=x["issuers"][0];prev=root
  for i in range(10):
   n=dict(x["issuers"][1]);n["issuer_fingerprint"]=fp("chain"+str(i));n["parent_issuer_fingerprint"]=prev["issuer_fingerprint"]
   n["authority_scope"]=list(prev["authority_scope"]);n["issuer_signature"]=prev["issuer_signature"]
   x["issuers"].append(n);prev=n
  r=verify_delegation_chain(x,prev["issuer_fingerprint"],root["issuer_fingerprint"],max_depth=3)
  self.assertIn("DELEGATION_DEPTH_EXCEEDED",r["errors"])
 def test_stale_crl_blocked(self):
  x,child,cert=signed_crl();x["this_update"]=NOW-MAX_CRL_AGE-1
  x["signature_hex"]=sign(canonical({k:v for k,v in x.items() if k not in ("signature_hex","signature_algorithm","signing_key_fingerprint")}),ECPRIV,"ECDSA-P256-SHA256")
  self.assertIn("REVOCATION_EVIDENCE_STALE",validate_crl(x,child,cert,NOW,ECPUB,provider=P)["errors"])
 def test_revoked_authority_blocked(self):
  x,child,cert=signed_crl("REVOKED")
  r=validate_crl(x,child,cert,NOW,ECPUB,provider=P)
  self.assertFalse(r["valid"]);self.assertIn("CERTIFICATE_REVOKED",r["errors"])
 def test_crl_effective_future_fails_closed(self):
  x,child,cert=signed_crl("REVOKED");x["revoked"][0]["effective_time"]=NOW+10
  x["signature_hex"]=sign(canonical({k:v for k,v in x.items() if k not in ("signature_hex","signature_algorithm","signing_key_fingerprint")}),ECPRIV,"ECDSA-P256-SHA256")
  self.assertIn("REVOCATION_SCHEDULED_BLOCK",validate_crl(x,child,cert,NOW,ECPUB,provider=P)["errors"])
 def test_good_ocsp_pass(self):
  x,child,cert=signed_ocsp()
  self.assertTrue(validate_ocsp(x,child,cert,NOW,"SYNTHETIC:nonce-1",ECPUB,provider=P)["valid"])
 def test_replayed_ocsp_blocked(self):
  x,child,cert=signed_ocsp()
  r=validate_ocsp(x,child,cert,NOW,"SYNTHETIC:nonce-1",ECPUB,provider=P,seen_response_ids={x["response_id"]})
  self.assertIn("OCSP_RESPONSE_REPLAYED",r["errors"])
 def test_ocsp_nonce_mismatch_blocked(self):
  x,child,cert=signed_ocsp()
  self.assertIn("OCSP_NONCE_MISMATCH",validate_ocsp(x,child,cert,NOW,"SYNTHETIC:other",ECPUB,provider=P)["errors"])
 def test_stale_ocsp_blocked(self):
  x,child,cert=signed_ocsp();x["this_update"]=NOW-MAX_OCSP_AGE-1
  x["signature_hex"]=sign(canonical({k:v for k,v in x.items() if k not in ("signature_hex","signature_algorithm","signing_key_fingerprint")}),ECPRIV,"ECDSA-P256-SHA256")
  self.assertIn("REVOCATION_EVIDENCE_STALE",validate_ocsp(x,child,cert,NOW,"SYNTHETIC:nonce-1",ECPUB,provider=P)["errors"])
 def test_ocsp_unknown_fails_closed(self):
  x,child,cert=signed_ocsp("UNKNOWN")
  self.assertIn("OCSP_STATUS_UNKNOWN",validate_ocsp(x,child,cert,NOW,"SYNTHETIC:nonce-1",ECPUB,provider=P)["errors"])
 def test_ocsp_revoked_fails_closed(self):
  x,child,cert=signed_ocsp("REVOKED")
  self.assertIn("CERTIFICATE_REVOKED",validate_ocsp(x,child,cert,NOW,"SYNTHETIC:nonce-1",ECPUB,provider=P)["errors"])
 def test_ocsp_wrong_certificate_blocked(self):
  x,child,cert=signed_ocsp()
  self.assertIn("OCSP_CERTIFICATE_MISMATCH",validate_ocsp(x,child,fp("other"),NOW,"SYNTHETIC:nonce-1",ECPUB,provider=P)["errors"])
 def test_receipt_chain_binds_repo35_and_revocation(self):
  with tempfile.TemporaryDirectory() as d:
   c=ReceiptChain(Path(d)/"r.jsonl");c.append(fp("issuer"),"SYNTHETIC:repo35-authority","SYNTHETIC:revocation","GOOD",{"x":1},True)
   self.assertEqual(c.verify()["entries"],1)
 def test_receipt_tamper_detected(self):
  with tempfile.TemporaryDirectory() as d:
   c=ReceiptChain(Path(d)/"r.jsonl");c.append(fp("issuer"),"SYNTHETIC:repo35-authority","SYNTHETIC:revocation","GOOD",{"x":1},True)
   c.path.write_text(c.path.read_text().replace("GOOD","FORGED"))
   with self.assertRaises(ValueError):c.verify()
 def test_synthetic_full_simulation_pass(self):
  x=run_simulation(ROOT)["simulation"]
  self.assertEqual(x["decision"],"AUTHORITY_REVOCATION_VERIFIED")
  self.assertTrue(x["issuer_signatures"]["valid"]);self.assertTrue(x["crl"]["valid"]);self.assertTrue(x["ocsp"]["valid"])
  self.assertEqual(x["receipt_chain"]["entries"],2);self.assertTrue(x["synthetic"])
  self.assertEqual(x["production_effect"],"NONE");self.assertEqual(x["ceremony_effect"],"NONE")
 def test_key_rotation_requires_distinct_key_and_reciprocal_link(self):
  x=registry();old=x["issuers"][1];new=dict(old)
  new["issuer_fingerprint"]=fp("rotated-child");new["key_fingerprint"]=EDFP
  new["supersedes_fingerprint"]=old["issuer_fingerprint"];new["superseded_by_fingerprint"]=None
  old["status"]="SUPERSEDED";old["superseded_by_fingerprint"]=new["issuer_fingerprint"]
  x["issuers"].append(new)
  self.assertIn("ISSUER_KEY_REUSE_WITHOUT_ROTATION",validate_registry(x,NOW)["errors"])
 def test_supersession_must_be_reciprocal(self):
  x=registry();old=x["issuers"][1];new=dict(old)
  new["issuer_fingerprint"]=fp("rotated-child");new["key_fingerprint"]=EDFP
  new["supersedes_fingerprint"]=old["issuer_fingerprint"];new["issuer_signature"]=old["issuer_signature"]
  old["status"]="SUPERSEDED";old["superseded_by_fingerprint"]=fp("wrong-target")
  x["issuers"].append(new)
  self.assertIn("KEY_ROTATION_SUPERSESSION_MISMATCH",validate_registry(x,NOW)["errors"])
 def test_crl_reason_code_invalid(self):
  x,child,cert=signed_crl("REVOKED");x["revoked"][0]["reason"]="MADE_UP"
  x["signature_hex"]=sign(canonical({k:v for k,v in x.items() if k not in ("signature_hex","signature_algorithm","signing_key_fingerprint")}),ECPRIV,"ECDSA-P256-SHA256")
  self.assertIn("CRL_REASON_INVALID",validate_crl(x,child,cert,NOW,ECPUB,provider=P)["errors"])
 def test_ocsp_produced_at_stale(self):
  x,child,cert=signed_ocsp();x["produced_at"]=NOW-MAX_OCSP_AGE-1
  x["signature_hex"]=sign(canonical({k:v for k,v in x.items() if k not in ("signature_hex","signature_algorithm","signing_key_fingerprint")}),ECPRIV,"ECDSA-P256-SHA256")
  self.assertIn("OCSP_PRODUCED_RESPONSE_STALE",validate_ocsp(x,child,cert,NOW,"SYNTHETIC:nonce-1",ECPUB,provider=P)["errors"])
 def test_fuzz_malformed_registry_shapes_fail_closed(self):
  for bad in (None,True,[],0,"bad",{}):
   x=validate_registry(bad,NOW);self.assertFalse(x["valid"])
 def test_fuzz_revocation_payload_shapes_fail_closed(self):
  for bad in (None,True,[],0,"bad",{}):
   self.assertFalse(validate_crl(bad,{},fp("cert"),NOW,ECPUB,provider=P)["valid"])
   self.assertFalse(validate_ocsp(bad,{},fp("cert"),NOW,"SYNTHETIC:nonce",ECPUB,provider=P)["valid"])
 def test_revoked_issuer_cannot_sign_current_crl(self):
  x,child,cert=signed_crl();child["status"]="REVOKED"
  self.assertIn("REVOCATION_ISSUER_NOT_ACTIVE",validate_crl(x,child,cert,NOW,ECPUB,provider=P)["errors"])
 def test_expired_issuer_key_cannot_sign_ocsp(self):
  x,child,cert=signed_ocsp();child["key_valid_until"]=NOW
  self.assertIn("REVOCATION_SIGNING_KEY_EXPIRED",validate_ocsp(x,child,cert,NOW,"SYNTHETIC:nonce-1",ECPUB,provider=P)["errors"])
 def test_duplicate_crl_certificate_entry_blocked(self):
  x,child,cert=signed_crl("REVOKED");x["revoked"].append(dict(x["revoked"][0]))
  x["signature_hex"]=sign(canonical({k:v for k,v in x.items() if k not in ("signature_hex","signature_algorithm","signing_key_fingerprint")}),ECPRIV,"ECDSA-P256-SHA256")
  self.assertIn("CRL_DUPLICATE_CERTIFICATE_ENTRY",validate_crl(x,child,cert,NOW,ECPUB,provider=P)["errors"])
 def test_revocation_receipt_replay_blocked(self):
  with tempfile.TemporaryDirectory() as d:
   c=ReceiptChain(Path(d)/"r.jsonl");args=(fp("issuer"),"SYNTHETIC:repo35-authority","SYNTHETIC:revocation","GOOD",{"x":1},True)
   c.append(*args)
   with self.assertRaises(ValueError):c.append(*args)
 def test_live_exact_zero_and_blocked(self):
  x=evaluate();self.assertEqual(x["issuer_count"],0);self.assertEqual(x["revocation_receipt_count"],0)
  self.assertEqual(x["authority_verification"],"NOT_VERIFIED")
  self.assertEqual(x["ceremony"],"NO_GO_UNCHANGED");self.assertEqual(x["production"],"BLOCKED_L0")
 def test_pii_rejected(self):
  from cpp.privacy import privacy_errors
  self.assertTrue(privacy_errors({"email":"fixture@example.invalid"}))
 def test_unknown_provider_fails_closed(self):
  from cpp.provider import OpenSSLProvider
  p=OpenSSLProvider(executable="/missing/openssl",fixture_root=F)
  r=p.verify("Ed25519",EDPUB,b"message",b"signature")
  self.assertFalse(r["valid"]);self.assertEqual(r["status"],"NOT_VERIFIED")
if __name__=="__main__":unittest.main(verbosity=2)
