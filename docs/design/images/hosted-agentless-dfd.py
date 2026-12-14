W,H=1680,1130
o=[]
def rect(x,y,w,h,fill,stroke,dash=None,rx=10,sw=1.5):
    o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"'+(f' stroke-dasharray="{dash}"' if dash else '')+'/>')
def text(x,y,s,size=13,weight=400,fill="#0f172a",anchor="start"):
    for i,line in enumerate(s.split("\n")):
        o.append(f'<text x="{x}" y="{y+i*(size+4)}" font-size="{size}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{line.replace("&","&amp;")}</text>')
def box(x,y,w,h,title,sub="",fill="#ffffff",stroke="#334155"):
    rect(x,y,w,h,fill,stroke)
    tl=title.split("\n"); ty=y+(22 if sub else h/2+5-(len(tl)-1)*8)
    text(x+w/2,ty,title,13,600,anchor="middle")
    if sub: text(x+w/2,y+40,sub,11,400,"#475569","middle")
def store(x,y,w,h,title,sub=""):
    rect(x,y,w,h,"#f8fafc","none",rx=0,sw=0)
    o.append(f'<path d="M{x},{y} H{x+w} M{x},{y+h} H{x+w} M{x},{y} V{y+h}" stroke="#334155" stroke-width="1.5" fill="none"/>')
    text(x+w/2,y+20,title,13,600,anchor="middle")
    if sub: text(x+w/2,y+37,sub,11,400,"#475569","middle")
def zone(x,y,w,h,label,color,fill):
    rect(x,y,w,h,fill,color,"8 5",14,2); text(x+14,y+22,label,13,700,color)
def arrow(pts,n=None,color="#475569",dash=None,lx=None,ly=None):
    d="M"+" L".join(f"{x},{y}" for x,y in pts)
    o.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2.2" stroke-linejoin="round" marker-end="url(#a{color[1:]})"'+(f' stroke-dasharray="{dash}"' if dash else '')+'/>')
    if n is not None:
        o.append(f'<circle cx="{lx}" cy="{ly}" r="12" fill="{color}" stroke="#fff" stroke-width="2"/>'); text(lx,ly+4.5,str(n),12,700,"#ffffff","middle")
cols={"#0e7490","#b91c1c","#6d28d9","#475569","#15803d"}
defs="".join(f'<marker id="a{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>' for c in cols)
o.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="Inter,Segoe UI,Helvetica,Arial,sans-serif"><defs>{defs}</defs><rect width="{W}" height="{H}" fill="#ffffff"/>')
text(30,38,"Hosted, agentless deployment: data flow diagram with defense-in-depth layers",20,700)
text(30,60,"Design only. Dashed boxes are trust boundaries. Numbered arrows are data flows; the arrow points from whoever opens the connection.",12,400,"#475569")
G,R,P,T,S="#15803d","#b91c1c","#6d28d9","#0e7490","#475569"
# Internet
zone(30,80,300,360,"UNTRUSTED: Internet",R,"#fef2f2")
box(60,120,240,52,"Attacker / any internet host","sees only the public side","#fff",R)
text(60,196,"real attack surface",11,600,R)
text(60,262,"Flow 1: external scan of the customer's\nverified public ranges, from our cloud",11,500,T)
box(60,330,240,62,"Customer users (browser)","SSO + MFA at customer IdP")
# Customer
zone(370,80,1280,360,"CUSTOMER NETWORK","#334155","#f8fafc")
box(395,150,150,62,"Edge firewall","public-side policy","#fff7ed","#c2410c")
zone(570,112,300,135,"DMZ: public side (public IPs)","#c2410c","#fff7ed")
box(590,150,125,62,"Web / mail","published services"); box(730,150,125,62,"VPN / portals","published services")
zone(570,268,300,160,"DMZ: corp-facing side (private IPs)","#a16207","#fefce8")
box(590,306,125,62,"Same DMZ hosts","private interfaces"); box(730,306,125,62,"App tier","reached from web")
text(590,392,"What can each DMZ host reach inward?",11,600,"#a16207")
text(590,410,"Flow 2: scope-limited discovery from the collector",11,500,G)
box(895,306,140,62,"Internal firewall","corp-side policy","#fefce8","#a16207")
zone(1060,268,250,160,"INTERNAL: restricted zones",P,"#f5f3ff")
box(1078,306,105,62,"Databases"); box(1193,306,105,62,"Corp LAN")
zone(1060,100,570,150,"MANAGEMENT NETWORK",G,"#f0fdf4")
box(1078,138,170,66,"Firewall managers","Panorama, FortiManager,\nCheck Point Mgmt")
box(1290,138,180,66,"Collector (1 per site)","container or VM,\nno inbound ports","#dcfce7",G)
text(1485,150,"Holds the read-only\nservice accounts.\nOutbound-only.",11,500,G)
text(1078,236,"Flow 3: read-only config pull",11,500,G)
text(1436,385,"Flow 4: outbound-only mTLS on 443.\nResults go up; jobs are polled.",11,500,G)
# Cloud
zone(30,470,1010,420,"NV TECH CLOUD (SaaS)",T,"#ecfeff")
box(60,510,235,62,"L1  Edge: WAF + API gateway","TLS 1.3, rate limits, collector mTLS")
box(60,600,235,62,"External scanner pool","fixed egress IPs, verified ranges only")
box(325,510,235,62,"L2  Ingestion API","validation, tenant from certificate")
box(325,600,235,62,"L2  Connector workers","cloud and manager APIs, read-only")
box(590,510,215,62,"L3  Analysis workers","parsers, segmentation, attack paths")
box(590,600,215,62,"L3  Web app + REST API","RBAC, audit log")
store(835,510,185,48,"Tenant data store","per-tenant keys"); store(835,574,185,48,"Secrets vault (KMS)","read-only creds, per tenant"); store(835,638,185,48,"Audit log","append-only")
text(60,770,"Defense in depth inside the cloud (every tenant isolated)",12,700,T)
text(60,790,"• Network: private subnets, no inbound except the edge; scanners and connectors leave through fixed IPs\n• Identity: each collector has a per-tenant client certificate; staff access is SSO, just-in-time and logged\n• Data: encrypted in transit and at rest with per-tenant keys; raw firewall configs encrypted separately\n• Application: every query is tenant-scoped; scans and pulls are limited to customer-approved scopes\n• Monitoring: append-only audit trail the customer can read; alerts on unusual collector behaviour",11.5)
text(60,878,"The cloud never opens a connection into a customer's private network. Private-side data arrives only through flow 4.",12,600,T)
# Customer cloud
zone(1070,470,580,200,"CUSTOMER CLOUD ACCOUNTS + SYSTEMS OF RECORD",P,"#f5f3ff")
box(1090,505,170,62,"AWS / Azure / GCP","security groups, NACLs,\nroutes, load balancers")
box(1280,505,170,62,"CMDB / EDR","asset + software inventory")
box(1470,505,160,62,"Internet-reachable\nfirewall managers")
text(1090,596,"Read-only roles the customer creates and can revoke (AWS AssumeRole with\nexternal ID, Azure Reader, GCP Viewer). No install. Partial coverage.",11.5)
rect(1070,690,580,200,"#ffffff","#cbd5e1",rx=10)
text(1088,714,"Coverage tiers",13,700)
text(1088,736,"A  API-only, zero install: flows 1, 5, 6, 7. Public exposure, cloud rules, and firewall policy\n    where a manager API is reachable. Attack paths from configuration only, lower confidence.\nB  Collector, recommended: adds flows 2, 3, 4. Private-side discovery, live firewall pulls,\n    verified reachability. Full attack-path coverage.\nC  Site-to-site VPN instead of a collector: same data as B, but it gives the cloud a routed\n    path inward, so it is offered only on request, with a dedicated tunnel and scope filters.\nNot offered: domain trust or domain-joined scanning. It gives a third party standing, broad\n    authority and makes the service a path into the customer's identity systems.",11.5)
# flows
arrow([(300,146),(342,146),(342,168),(395,168)],"!",R,lx=342,ly=146)
arrow([(295,631),(310,631),(310,455),(358,455),(358,198),(395,198)],1,T,lx=358,ly=300)
arrow([(545,181),(590,181)])
arrow([(1340,204),(1340,258),(652,258),(652,306)],2,G,lx=870,ly=258)
arrow([(1290,171),(1248,171)],3,G,lx=1269,ly=171)
arrow([(1420,204),(1420,455),(442,455),(442,510)],4,G,lx=1420,ly=350)
arrow([(442,662),(442,735),(1050,735),(1050,536),(1090,536)],5,P,lx=700,ly=735)
arrow([(500,662),(500,752),(1060,752),(1060,655),(1550,655),(1550,567)],6,P,"6 4",lx=800,ly=752)
arrow([(180,392),(180,455),(120,455),(120,510)],7,S,lx=180,ly=425)
arrow([(295,541),(325,541)]); arrow([(560,541),(590,541)]); arrow([(805,534),(835,534)])
arrow([(855,337),(895,337)]); arrow([(1035,337),(1078,337)])
rect(30,905,1620,205,"#f8fafc","#cbd5e1",rx=10)
text(48,930,"Data flows and the control at each boundary",13,700)
rows=[("1","Cloud scanner → customer public IPs","Port and service discovery of the public side","Ranges need ownership proof (DNS or ASN) and approval; fixed source IPs; rate caps; non-intrusive"),
("2","Collector → DMZ private side and internal ranges","Discovery and reachability checks","Only inside the customer-approved scope; placed and firewalled by the customer; TCP connect, no exploits"),
("3","Collector → firewalls and managers","Read-only configuration export","Customer-issued read-only accounts stay on the collector and are never sent to the cloud"),
("4","Collector → NV Tech ingestion","Normalized results, encrypted configs, heartbeats","Outbound-only mTLS; per-tenant certificate; no listener; signed job definitions; customer can cut it at their firewall"),
("5","NV Tech connectors → cloud provider APIs","Security groups, routes, load balancers","Customer-created read-only role with external ID; revocable; least-privilege policy published"),
("6","NV Tech connectors → manager, CMDB, EDR APIs","Policy and inventory (API-only tier)","Internet-reachable endpoints only; read-only API keys in the vault; allow-list to our egress IPs"),
("7","User → web app","Findings, attack paths, reports","Customer SSO + MFA, RBAC, tenant isolation, audit log")]
y=952
text(48,y,"#",11,700); text(75,y,"Flow",11,700); text(430,y,"Data",11,700); text(800,y,"Controls",11,700)
for n,a,b,c in rows:
    y+=21; text(48,y,n,11.5,700,T); text(75,y,a,11.5); text(430,y,b,11.5); text(800,y,c,11.5)
o.append("</svg>")
open("images/hosted-agentless-dfd.svg","w").write("\n".join(o))
