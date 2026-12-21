"""One stylesheet. The only strong colour on the page is severity; teal is reserved for human decisions."""

FONTS = ("@import url('https://fonts.googleapis.com/css2?family=Newsreader:ital,opsz,wght@0,6..72,400;0,6..72,500;1,6..72,400"
         "&family=Schibsted+Grotesk:wght@400;500;600;800&display=swap');")

_RAW = """
:root{--ink:#1C2830;--slate:#5A6B75;--rule:#D3DBDE;--paper:#F3F5F5;--panel:#FFFFFF;--teal:#0F5C63;
--s1:#B3261E;--s2:#D9730D;--s3:#B8921A;--s4:#3F7D5A;
--sans:'Schibsted Grotesk',system-ui,-apple-system,'Segoe UI',sans-serif;--serif:'Newsreader',Georgia,'Times New Roman',serif}
.stApp{color:var(--ink)}
.stApp *:not([data-testid="stIconMaterial"]):not(.material-icons){font-family:var(--sans)}
.stApp [data-testid="stIconMaterial"]{font-family:"Material Symbols Rounded"!important;font-feature-settings:"liga";letter-spacing:normal}
.stApp p.summary,.stApp p.uncertain{font-family:var(--serif)!important}
header[data-testid="stHeader"]{background:transparent}
#MainMenu,footer{visibility:hidden}
.block-container{padding-top:2.2rem;max-width:1180px}
h1,h2,h3{font-family:var(--sans);letter-spacing:-.01em;color:var(--ink)}
.appname{font-weight:800;font-size:1.5rem;letter-spacing:-.02em;margin:0}
.appsub{color:var(--slate);margin:.1rem 0 1.4rem;max-width:62ch}

/* the triage tag: the one loud thing on the page */
.tag{display:flex;min-height:150px;background:var(--panel);border:1px solid var(--rule);border-radius:4px;overflow:hidden;margin:.2rem 0 1rem}
.tag .band{flex:0 0 168px;display:flex;flex-direction:column;justify-content:center;align-items:flex-start;padding:1.1rem 1.3rem;color:#fff}
.tag .sev{font-weight:800;font-size:2.9rem;line-height:1;letter-spacing:-.03em}
.tag .sevword{font-size:1rem;font-weight:500;margin-top:.35rem;opacity:.95}
.tag .verdict{padding:1.1rem 1.5rem;display:flex;flex-direction:column;justify-content:center}
.tag h2{margin:0 0 .3rem;font-size:1.7rem;font-weight:600;line-height:1.2}
.tag .meta{margin:0;color:var(--slate)}
.tag .human{margin:.7rem 0 0;font-weight:500}
.tag .human.needed{color:var(--teal)}
.sev-SEV1 .band,.chip.sev-SEV1{background:var(--s1)}.sev-SEV2 .band,.chip.sev-SEV2{background:var(--s2)}
.sev-SEV3 .band,.chip.sev-SEV3{background:var(--s3)}.sev-SEV4 .band,.chip.sev-SEV4{background:var(--s4)}
.chip{display:inline-block;color:#fff;font-weight:600;font-size:.82rem;padding:.05rem .45rem;border-radius:3px}

.note{padding:.7rem 1rem;border-left:4px solid;margin:.4rem 0;background:var(--panel);border-radius:0 3px 3px 0}
.note.bad{border-color:var(--s1)}.note.warn{border-color:var(--s3)}

.summary{font-family:var(--serif);font-size:1.28rem;line-height:1.55;max-width:62ch;margin:.4rem 0 .3rem}
.fine{color:var(--slate);font-size:.9rem;max-width:70ch}
.uncertain{font-family:var(--serif);font-size:1.08rem;line-height:1.55;max-width:62ch}
.ask{margin-top:.2rem;max-width:66ch}

.evidence,.plan{list-style:none;margin:.4rem 0;padding:0}
.ev{background:var(--panel);border-left:5px solid var(--slate);padding:.55rem .9rem;margin:.45rem 0;border-radius:0 3px 3px 0}
.ev.k-runbook{border-color:var(--teal)}.ev.k-past_incident{border-color:#6B5B95}.ev.k-deployment{border-color:var(--s2)}
.ev.k-health{border-color:var(--s4)}.ev.k-alert{border-color:var(--s3)}.ev.empty{border-color:var(--rule)}
.evh{display:flex;gap:.8rem;align-items:baseline}.evh span{color:var(--slate);font-size:.88rem}
.ev p{margin:.2rem 0 0;font-size:.93rem;line-height:1.45}

.changes{background:#FBF3E4;border:1px solid #E9D3A4;padding:.8rem 1rem;border-radius:3px;margin:.8rem 0}
.changes p{margin:.1rem 0 .4rem}.changes ul{margin:.2rem 0 0 1.1rem;padding:0}

.step{background:var(--panel);border-left:5px solid var(--rule);padding:.55rem .9rem;margin:.45rem 0;border-radius:0 3px 3px 0}
.step.done{border-color:var(--s4)}.step.wait{border-color:var(--teal);background:#EAF3F3}
.step.no{border-color:var(--s1)}.step.manual{border-color:var(--slate)}.step.idle{opacity:.7}
.sh{display:flex;gap:.7rem;align-items:baseline;flex-wrap:wrap}.state{font-weight:600}
.tool{color:var(--slate);font-size:.9rem}.step p{margin:.2rem 0 0;font-size:.93rem}

.slip{background:var(--panel);border:2px solid var(--teal);border-radius:4px;padding:.9rem 1.1rem;margin:.6rem 0}
.slip-title{font-weight:800;font-size:1.1rem;margin:0 0 .5rem;display:flex;justify-content:space-between;gap:1rem}
.impact{font-weight:500;font-size:.85rem;color:var(--s1)}
.slip dl{display:grid;grid-template-columns:8.5rem 1fr;gap:.25rem .8rem;margin:0}
.slip dt{color:var(--slate)}.slip dd{margin:0}
.decided{padding:.5rem .9rem;border-left:5px solid var(--rule);background:var(--panel);margin:.4rem 0}
.decided.done{border-color:var(--s4)}.decided.no{border-color:var(--s1)}

.stTabs [data-baseweb="tab-list"]{gap:1.4rem;border-bottom:1px solid var(--rule)}
.stTabs [data-baseweb="tab"]{font-weight:600;padding:.5rem 0}
.empty-state{border:1px dashed var(--rule);padding:2.2rem 1.5rem;border-radius:4px;color:var(--slate);max-width:60ch}
.empty-state b{color:var(--ink);display:block;font-size:1.15rem;margin-bottom:.3rem}
section[data-testid="stSidebar"]{background:#E8EDEE}
@media (max-width:760px){.tag{flex-direction:column}.tag .band{flex:0 0 auto}.slip dl{grid-template-columns:1fr}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
"""

# Streamlit ships its own element styles with fairly high specificity. Scoping every rule under .stApp
# makes ours win without sprinkling !important everywhere.
def _scope(css: str) -> str:
    out, i, n = [], 0, len(css)
    while i < n:
        j = css.find("{", i)
        if j == -1:
            out.append(css[i:])
            break
        head = css[i:j].strip()
        depth, k = 1, j + 1
        while k < n and depth:
            depth += {"{": 1, "}": -1}.get(css[k], 0)
            k += 1
        body = css[j + 1:k - 1]
        if head.startswith("@media"):
            out.append(f"{head}{{{_scope(body)}}}")
        elif head.startswith(":root") or head.startswith("@"):
            out.append(f"{head}{{{body}}}")
        else:
            sels = [x.strip() for x in head.split(",")]
            out.append(",".join(x if x.startswith(".stApp") else f".stApp {x}" for x in sels) + f"{{{body}}}")
        i = k
    return "".join(out)


CSS = FONTS + _scope(_RAW) + """
.stApp [data-testid="stMarkdownContainer"] h3{font-size:1.12rem;font-weight:600;margin:1.4rem 0 .3rem;padding:0}
.stApp [data-testid="stMarkdownContainer"] ul.evidence,.stApp [data-testid="stMarkdownContainer"] ol.plan{margin:.3rem 0}
.stApp [data-testid="stMarkdownContainer"] li.ev,.stApp [data-testid="stMarkdownContainer"] li.step{margin:.45rem 0}
"""
