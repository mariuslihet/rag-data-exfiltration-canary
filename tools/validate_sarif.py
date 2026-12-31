"""Validate actual SARIF output against an explicitly supplied local schema."""
import argparse,json,sys
from pathlib import Path
root=Path(__file__).resolve().parents[1];sys.path.append(str(root/'data/schema-tools'))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('report',type=Path);p.add_argument('--schema',required=True,type=Path);a=p.parse_args()
    try:
        from jsonschema import Draft7Validator,FormatChecker
        schema=json.loads(a.schema.read_text(encoding='utf-8'));report=json.loads(a.report.read_text(encoding='utf-8'));Draft7Validator.check_schema(schema);errors=list(Draft7Validator(schema,format_checker=FormatChecker()).iter_errors(report))
        if errors:print(json.dumps(dict(valid=False,errors=[dict(path=list(e.absolute_path),message=e.message) for e in errors]),indent=2));raise SystemExit(2)
        print(json.dumps(dict(valid=True,results=sum(len(run.get('results',[])) for run in report['runs']),schema=str(a.schema.resolve()),coverage='Actual local schema validation. No remote schema retrieval or generated findings are used.')))
    except (ImportError,OSError,ValueError,KeyError) as error:print(json.dumps(dict(error=str(error))));raise SystemExit(2)
if __name__=='__main__':main()
