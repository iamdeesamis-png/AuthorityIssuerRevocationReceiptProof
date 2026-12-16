import argparse,json
from pathlib import Path
from .live import evaluate
from .synthetic import run_simulation
from .registry import validate_registry,verify_registry_signatures
from .receipts import ReceiptChain
ROOT=Path(__file__).resolve().parents[1]
def dump(p,x):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,indent=2,sort_keys=True)+"\n")
def main():
 ap=argparse.ArgumentParser(prog="authority-revocation-proof");sp=ap.add_subparsers(dest="cmd",required=True)
 for c in ("initialize","live-evaluate","simulate","verify-synthetic-receipts"):sp.add_parser(c)
 r=sp.add_parser("verify-registry");r.add_argument("input")
 a=ap.parse_args()
 if a.cmd=="initialize":
  x=evaluate();dump(ROOT/"examples/live-authority-evaluation.json",x)
  print(json.dumps(x,indent=2));return
 if a.cmd=="live-evaluate":
  x=evaluate();dump(ROOT/"examples/live-authority-evaluation.json",x);print(json.dumps(x,indent=2));return
 if a.cmd=="simulate":
  x=run_simulation(ROOT);dump(ROOT/"examples/synthetic-issuer-revocation-decision.json",x)
  print(json.dumps(x["simulation"],indent=2));return
 if a.cmd=="verify-synthetic-receipts":
  x=ReceiptChain(ROOT/"fixtures/synthetic/issuer-revocation-receipts.jsonl").verify()
  print(json.dumps(x,indent=2));return
 if a.cmd=="verify-registry":
  reg=json.loads(Path(a.input).read_text())
  x={"policy":validate_registry(reg,1800000000),
   "signatures":verify_registry_signatures(reg,ROOT/"fixtures/synthetic")}
  print(json.dumps(x,indent=2));return
if __name__=="__main__":main()
