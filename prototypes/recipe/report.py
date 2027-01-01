"""Draft execution report; never grants qualification."""
import json
from html import escape
from datetime import datetime, timezone

def report(evidence):
    status=evidence.get("status")
    if status not in {"PASS","FAIL","ERROR","NOT_RUN"}:
        raise ValueError("invalid status")
    if status=="PASS" and (type(evidence.get("exitCode")) is not int or evidence["exitCode"]!=0 or not evidence.get("artifacts")):
        raise ValueError("inconsistent evidence")
    return {"version":1,"generated_at":datetime.now(timezone.utc).isoformat(),
            "project":evidence["project"],"commit":evidence["commit"],
            "campaign":evidence["campaign"],"execution_status":status,
            "qualification":"NO_GO","independent_review":"PENDING",
            "artifacts":evidence.get("artifacts",[])}

def render_json(pv):
    return json.dumps(pv,ensure_ascii=False,indent=2)

def render_html(pv):
    rows="".join("<tr><th>"+escape(k)+"</th><td>"+escape(str(pv[k]))+"</td></tr>" for k in ("project","commit","campaign","execution_status","qualification","independent_review","generated_at"))
    artifacts="".join("<li>"+escape(a["path"])+" — "+escape(a["sha256"])+"</li>" for a in pv["artifacts"])
    return '<!doctype html><html lang="fr"><meta charset="utf-8"><title>PV provisoire</title><h1>PV de recette provisoire</h1><table>'+rows+'</table><h2>Preuves déclarées</h2><ul>'+artifacts+'</ul><p>Authenticité et qualification indépendante non vérifiées.</p></html>'
