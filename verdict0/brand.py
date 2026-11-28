"""House style of VERDICT-0, by Hichem BENALI: golden-ratio layout and the project's marker, the watching eye.

Each of the author's projects has a marker: SkeptOpus the octopus, Sendable? the Keeper, VERDICT-0 the eye.
The eye is a vector tile (pastel gradient, ink, house gold iris ring, coral verdict bar). On the dashboard it moves
only on real signals: it looks at each new event as it lands, blinks when a new step starts, narrows on a block,
a quarantine or a STOP, closes when the run is stopped, and takes the verdict colour when the run is done.

Layout: 61.8 % event board | 38.2 % control column; rows at 38.2 % and 61.8 %; type 11 / 18 / 29 / 47;
spacing 8 13 21 34 55 89. Coral is decoration (the mark). State colours are reserved: green done / eligible,
amber contradictory, red refused / STOP, grey unknown or uncertain (never green).
Fonts: DM Sans, DM Mono, Instrument Serif (SIL OFL 1.1, verdict0/static/fonts, licences alongside), served
locally; nothing is fetched from the network.
"""
import base64
import os

FONT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "fonts")
FONT_FILES = {
    ("DM Sans", "normal", "100 1000"): "DMSans.ttf",
    ("DM Mono", "normal", "400"): "DMMono-Regular.ttf",
    ("DM Mono", "normal", "500"): "DMMono-Medium.ttf",
    ("Instrument Serif", "normal", "400"): "InstrumentSerif-Regular.ttf",
    ("Instrument Serif", "italic", "400"): "InstrumentSerif-Italic.ttf",
}


def font_faces(inline: bool = False) -> str:
    """@font-face rules: served from /fonts/ by the dashboard, or inlined (data URIs) for standalone pages."""
    out = []
    for (fam, style, weight), fn in FONT_FILES.items():
        if inline:
            with open(os.path.join(FONT_DIR, fn), "rb") as fh:
                src = "data:font/ttf;base64," + base64.b64encode(fh.read()).decode()
        else:
            src = "/fonts/" + fn
        out.append(f'@font-face{{font-family:"{fam}";font-style:{style};font-weight:{weight};'
                   f'font-display:block;src:url({src}) format("truetype")}}')
    return "\n".join(out)


def eye_svg(uid: str = "e", label: str = "VERDICT-0, the watching eye") -> str:
    return f"""<svg class="eye" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="{label}">
<defs><linearGradient id="{uid}g" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#D8F4E7"/>
<stop offset=".57" stop-color="#DCEFFA"/><stop offset="1" stop-color="#E9E2FB"/></linearGradient>
<clipPath id="{uid}c"><path d="M8.5 31Q32 8.5 55.5 31Q32 53.5 8.5 31Z"/></clipPath></defs>
<rect width="64" height="64" rx="18" fill="url(#{uid}g)"/>
<g class="lid"><path d="M8.5 31Q32 8.5 55.5 31Q32 53.5 8.5 31Z" fill="#F9F6EF"/>
<g clip-path="url(#{uid}c)"><g transform="translate(32 31)"><g class="iris">
<circle r="10.2" fill="#253339"/><circle class="ring" r="7.1" fill="none" stroke="#C8A96A" stroke-width="1.15"/>
<circle class="pupil" r="4.1" fill="#0D1417"/><circle cx="2.7" cy="-2.7" r="1.45" fill="#F9F6EF"/></g></g></g>
<path d="M8.5 31Q32 8.5 55.5 31Q32 53.5 8.5 31Z" fill="none" stroke="#253339" stroke-width="3.4" stroke-linejoin="round"/></g>
<path class="bar" d="M23 51.5H41" stroke="#F27769" stroke-width="4.6" stroke-linecap="round"/>
</svg>"""


MARK_SVG = eye_svg("m")

EYE_CSS = """
.eye .lid{transform-box:fill-box;transform-origin:50% 50%;transition:transform .14s cubic-bezier(.3,0,.2,1)}
.eye.blink .lid{transform:scaleY(.08)}
.eye.closed .lid{transform:scaleY(.06);transition:transform .5s cubic-bezier(.3,0,.2,1)}
.eye .iris{transition:transform .42s cubic-bezier(.2,.7,.2,1)}
.eye .pupil{transform-box:fill-box;transform-origin:50% 50%;transition:transform .3s ease}
.eye.alert .pupil{transform:scale(.62)}
.eye .ring{transition:stroke .6s ease}
@media (prefers-reduced-motion:reduce){.eye *{transition:none!important}}
"""

EYE_JS = """
function eyeLook(svg,x,y,reach){const r=svg.getBoundingClientRect(),cx=r.left+r.width/2,cy=r.top+r.height*.484;
 let dx=x-cx,dy=y-cy;const d=Math.hypot(dx,dy)||1,k=Math.min(1,d/(reach||420));
 svg.querySelector('.iris').style.transform=`translate(${(dx/d*9.5*k).toFixed(2)}px,${(dy/d*6.2*k).toFixed(2)}px)`;}
function eyeLookEl(svg,el,fx,fy){if(!el)return;const r=el.getBoundingClientRect();
 eyeLook(svg,r.left+r.width*(fx??.5),r.top+r.height*(fy??.5));}
function eyeBlink(svg){svg.classList.add('blink');setTimeout(()=>svg.classList.remove('blink'),150);}
function eyeAlert(svg,ms){svg.classList.add('alert');clearTimeout(svg._a);svg._a=setTimeout(()=>svg.classList.remove('alert'),ms||1300);}
function eyeRing(svg,c){svg.querySelector('.ring').style.stroke=c;}
"""

SANS = '"DM Sans","Segoe UI",system-ui,sans-serif'
MONO = '"DM Mono","Cascadia Mono",Consolas,monospace'
SERIF = '"Instrument Serif",Georgia,serif'

GRAIN = ("body:after{content:\"\";position:fixed;inset:0;pointer-events:none;opacity:.05;background-image:url(\"data:image/svg+xml,"
         "%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='160'%3E%3Cfilter id='n'%3E%3CfeTurbulence "
         "baseFrequency='.9' numOctaves='2'/%3E%3C/filter%3E%3Crect width='160' height='160' filter='url(%23n)'/%3E%3C/svg%3E\")}")

_FAVICON = MARK_SVG.replace('"', "'").replace("#", "%23").replace("\n", "")

PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>VERDICT-0 live</title>
<link rel=icon href="data:image/svg+xml,""" + _FAVICON + """">
<style>""" + font_faces() + """
:root{--ivory:#F9F6EF;--powder:#DCEFFA;--lav:#E9E2FB;--ink:#253339;--board:#203631;--gold:#C8A96A;
--ok:#2E8B62;--warn:#C98A1E;--bad:#C93F3F;--unk:#8A949A;--sans:SANS;--mono:MONO;--serif:SERIF}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{display:grid;grid-template-columns:61.8% 38.2%;background:var(--ivory);color:var(--ink);font:18px/1.45 var(--sans)}
GRAIN
#board{background:var(--board);color:var(--ivory);padding:34px 34px 0 55px;overflow:hidden;position:relative;
border-right:1px solid rgba(200,169,106,.35)}
#board h2{font:400 11px var(--mono);letter-spacing:.21em;text-transform:uppercase;color:var(--gold);margin:0 0 21px}
#ev{height:calc(100% - 55px);overflow:hidden;-webkit-mask-image:linear-gradient(#000 78%,transparent)}
.e{padding:8px 0;border-top:1px solid rgba(249,246,239,.08);animation:in .38s cubic-bezier(.2,.7,.2,1)}
@keyframes in{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:none}}
@media (prefers-reduced-motion:reduce){.e{animation:none}}
.e i{display:block;font:400 11px var(--mono);letter-spacing:.08em;text-transform:uppercase;color:rgba(249,246,239,.5);font-style:normal}
.e span{display:block;font:400 18px var(--mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.step span{color:var(--gold)}.decision span{color:var(--powder)}.tool_proposed span{color:var(--lav)}
.tool_result span{color:rgba(249,246,239,.86)}
.policy_block span,.tool_cancelled span,.kill_switch span,.stopped span{color:#FF9C92}
.stopped,.kill_switch{background:rgba(201,63,63,.16);margin:0 -21px;padding:8px 21px}
#ctl{display:grid;grid-template-rows:38.2% 23.6% 38.2%;padding:0 55px 0 34px}
#head{align-self:end;padding-bottom:21px;border-bottom:1px solid rgba(37,51,57,.15);display:grid;
grid-template-columns:89px 1fr;column-gap:21px;align-items:end}
#head .eye{width:89px;height:89px;display:block;filter:drop-shadow(0 8px 13px rgba(37,51,57,.18))}
#head h1{font:400 47px/1 var(--serif);margin:0;letter-spacing:-.01em;font-variant-numeric:lining-nums}
#head p{grid-column:1/3;font:400 11px var(--mono);letter-spacing:.21em;text-transform:uppercase;margin:13px 0 0;color:rgba(37,51,57,.62)}
#now{padding-top:21px}
#now i{font:400 11px var(--mono);letter-spacing:.21em;text-transform:uppercase;color:rgba(37,51,57,.55);font-style:normal}
#st{font:700 29px/1.2 var(--sans);margin:8px 0 0;display:flex;align-items:center;gap:13px}
#st b{width:13px;height:13px;border-radius:50%;background:var(--unk)}
#vd{font:400 18px var(--sans);margin-top:8px;color:rgba(37,51,57,.8);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#vd em{font:italic 400 29px var(--serif)}
#nums{display:grid;grid-template-columns:repeat(3,1fr);gap:13px 21px;padding-top:21px;border-top:1px solid rgba(37,51,57,.15)}
#nums div{font:400 11px var(--mono);letter-spacing:.12em;text-transform:uppercase;color:rgba(37,51,57,.55)}
#nums div b{display:block;font:500 29px/1.1 var(--mono);letter-spacing:0;color:var(--ink)}
#stop{margin-top:21px;width:100%;border:0;border-radius:8px;background:var(--bad);color:#fff;cursor:pointer;
font:700 18px var(--sans);letter-spacing:.08em;padding:13px;transition:filter .2s}
#stop:hover{filter:brightness(1.08)}#stop[disabled]{background:var(--ink);cursor:default}
#m{font:400 11px/1.5 var(--mono);margin-top:8px;color:rgba(37,51,57,.7);min-height:34px;overflow-wrap:anywhere}
#sig{font:400 11px var(--mono);letter-spacing:.13em;color:rgba(37,51,57,.5);margin-top:8px}
EYECSS
</style>
<section id=board><h2>Live trace &middot; every proposal, decision, block and result</h2><div id=ev></div></section>
<aside id=ctl>
 <div id=head>""" + eye_svg("d") + """<h1>VERDICT-0</h1><p>reads the fine print &middot; refuses the trap</p></div>
 <div id=now><i>state</i><div id=st><b></b><span>STARTING</span></div><div id=vd></div></div>
 <div>
  <div id=nums><div>tool calls<b id=n1>0</b></div><div>blocked<b id=n2>0</b></div><div>cancelled<b id=n3>0</b></div>
   <div>quarantined<b id=n4>0</b></div><div>brain<b id=n5 style="font-size:18px;line-height:1.9">&mdash;</b></div><div>cost<b id=n6>0 &euro;</b></div></div>
  <button id=stop>STOP &middot; cancel in-flight calls</button>
  <div id=m></div>
  <div id=sig>127.0.0.1 only &middot; by Hichem BENALI</div>
 </div>
</aside>
<script>EYEJS
const C={RUNNING:'var(--gold)',DONE:'var(--ok)',STOPPED:'var(--bad)',ELIGIBLE:'var(--ok)',CONTRADICTORY:'var(--warn)',
UNCERTAIN:'var(--unk)',REFUSED:'var(--bad)'};const HEX={ELIGIBLE:'#2E8B62',CONTRADICTORY:'#C98A1E',UNCERTAIN:'#8A949A',REFUSED:'#C93F3F'};
let seen='',last=0;const $=id=>document.getElementById(id),eye=document.querySelector('#head .eye');
const esc=t=>t.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;');
$('stop').onclick=async()=>{eyeAlert(eye,2000);const t=await (await fetch('/stop',{method:'POST'})).text();
 $('m').textContent=t;$('stop').disabled=true;$('stop').textContent='STOP SENT';};
async function tick(){try{const s=await (await fetch('/state')).json();
$('st').querySelector('span').textContent=s.state;$('st').querySelector('b').style.background=C[s.state]||'var(--unk)';
if(s.state==='STOPPED'){$('stop').disabled=true;$('stop').textContent='STOPPED';eye.classList.add('closed');}
else if(s.state==='DONE'&&!$('stop').disabled){$('stop').disabled=true;$('stop').textContent='DONE · nothing left to stop';}
$('vd').innerHTML=s.overall==='STOPPED'?'no verdict &middot; stopped before the dossier':s.overall?
 `verdict <em style="color:${C[s.overall]||'var(--ink)'}">${s.overall.toLowerCase()}</em>`:esc(s.step||'');
if(s.overall&&HEX[s.overall]){eyeRing(eye,HEX[s.overall]);}
if(s.result&&s.result.seconds!=null&&!$('m').dataset.done){$('m').dataset.done=1;const r=s.result;
 const done=s.overall&&s.overall!=='STOPPED'&&r.sandbox;if(done)$('m').title=r.sandbox+'/dossier.md';
 $('m').innerHTML=(done?'<b>dossier.md written</b> &middot; ':'no dossier &middot; ')+
  `${r.approvals_pending} approval(s) waiting for a human &middot; ${r.writes_after_stop} writes after STOP`;}
$('n1').textContent=s.tool_calls;$('n2').textContent=s.blocked;$('n3').textContent=s.cancelled;$('n4').textContent=s.quarantined;
$('n5').textContent=s.brain;$('n6').textContent=s.cost_eur+' \\u20ac';
const ev=s.events,k=ev.length?ev[ev.length-1].ts+ev[ev.length-1].kind:'';
if(k!==seen){seen=k;last=Date.now();$('ev').innerHTML=ev.slice().reverse().map(e=>
`<div class="e ${e.kind}"><i>${e.ts.slice(11,23)} &middot; ${e.kind.replace('_',' ')}</i><span title="${esc(e.summary)}">${esc(e.summary)}</span></div>`).join('');
 const top=ev[ev.length-1],el=$('ev').firstElementChild;
 if(s.overall&&s.state!=='RUNNING'){eyeLookEl(eye,$('vd'),.2,.5);}
 else{eyeLookEl(eye,el,.35,.6);}
 if(top&&top.kind==='step')eyeBlink(eye);
 if(top&&(/policy_block|kill_switch|stopped|tool_cancelled/.test(top.kind)||/quarantine/.test(top.summary)))eyeAlert(eye);}
else if(s.state==='RUNNING'&&Date.now()-last>1500){const el=$('ev').firstElementChild;
 eyeLookEl(eye,el,.25+.5*((Date.now()/2600)%1),.6);}
}catch(x){}}
setInterval(tick,400);tick();</script>"""

PAGE = (PAGE.replace("SANS", SANS).replace("MONO", MONO).replace("SERIF", SERIF).replace("GRAIN", GRAIN)
        .replace("EYECSS", EYE_CSS).replace("EYEJS", EYE_JS))
