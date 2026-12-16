import json,hashlib
def canonical(value):
 return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
def digest(value):return hashlib.sha256(canonical(value)).hexdigest()
def fingerprint(data):return hashlib.sha256(data).hexdigest()
