from .model import MAX_DELEGATION_DEPTH
def verify_delegation_chain(registry,issuer_fp,root_fp,max_depth=MAX_DELEGATION_DEPTH):
 by={x.get("issuer_fingerprint"):x for x in registry.get("issuers",[]) if isinstance(x,dict)}
 errors=[];seen=set();current=issuer_fp;depth=0;effective_scope=None
 while current!=root_fp:
  if current in seen:errors.append("DELEGATION_CYCLE");break
  seen.add(current);node=by.get(current)
  if not node:errors.append("DELEGATION_ISSUER_MISSING");break
  if depth>=max_depth:errors.append("DELEGATION_DEPTH_EXCEEDED");break
  parent=node.get("parent_issuer_fingerprint")
  if not parent:errors.append("DELEGATION_ROOT_REFERENCE_MISSING");break
  scope=set(node.get("authority_scope",[]))
  if effective_scope is None:effective_scope=scope
  elif not scope.issubset(effective_scope):errors.append("DELEGATION_SCOPE_ESCALATION")
  effective_scope=scope if effective_scope is None else effective_scope & scope
  parent_node=by.get(parent)
  if parent_node and not scope.issubset(set(parent_node.get("authority_scope",[]))):
   errors.append("DELEGATION_SCOPE_ESCALATION")
  current=parent;depth+=1
 if current==root_fp:
  root=by.get(root_fp)
  if root is None:errors.append("ROOT_OF_AUTHORITY_NOT_REGISTERED")
  else:
   if root.get("parent_issuer_fingerprint") is not None:
    errors.append("DELEGATION_CYCLE" if root.get("parent_issuer_fingerprint") in seen else "ROOT_AUTHORITY_MUST_NOT_BE_DELEGATED")
   if effective_scope is not None and not effective_scope.issubset(set(root.get("authority_scope",[]))):errors.append("DELEGATION_SCOPE_ESCALATION")
 return {"valid":not errors,"errors":list(dict.fromkeys(errors)),"depth":depth,
  "effective_scope":sorted(effective_scope or []),"root_reference":root_fp}
