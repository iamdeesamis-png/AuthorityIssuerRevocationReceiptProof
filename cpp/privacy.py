import re
DENY={"name","full_name","email","phone","address","date_of_birth","government_id","ssn","passport","biometric","photo","document_image","password","token","secret","private_key","credential"}
FP=re.compile(r"^[0-9a-f]{64}$")
REF=re.compile(r"^(?:REF|EVIDENCE|DOC|SYNTHETIC|METHOD|MITIGATION|AUTH|REVOCATION|PROOF|ISSUER|KEY|DELEGATION|CRL|OCSP|SIG):[A-Za-z0-9._:/-]{1,180}$")
def valid_fp(x):return isinstance(x,str) and FP.fullmatch(x) is not None
def valid_ref(x):return isinstance(x,str) and REF.fullmatch(x) is not None
def privacy_errors(x,path="$"):
 e=[]
 if isinstance(x,dict):
  for k,v in x.items():
   key=str(k).lower()
   if key in DENY or any(t in key for t in ("_name","email","phone","address","birth","ssn","passport","credential","password","secret","private_key","biometric","photo","image")):e.append("PII_OR_SECRET_FIELD_FORBIDDEN:"+path+"."+str(k))
   if key.endswith("_reference") and v is not None and not valid_ref(v):e.append("OPAQUE_REFERENCE_INVALID:"+path+"."+str(k))
   e.extend(privacy_errors(v,path+"."+str(k)))
 elif isinstance(x,list):
  for i,v in enumerate(x):e.extend(privacy_errors(v,f"{path}[{i}]"))
 elif isinstance(x,str) and "@" in x:e.append("EMAIL_LIKE_VALUE_FORBIDDEN:"+path)
 return e
