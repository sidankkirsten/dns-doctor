import base64, json, re, time, threading, datetime, pathlib, xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit,parse_qs
import dns.message,dns.flags,dns.dnssec as sec,dns.rrset,dns.name,dns.rcode,httpx
root=pathlib.Path(__file__).resolve().parent
client=httpx.Client(timeout=5,limits=httpx.Limits(max_connections=6))
slots=threading.BoundedSemaphore(3)
def query(name,kind,cd=True):
    q=dns.message.make_query(name,kind,want_dnssec=True,id=0)
    q.flags |= dns.flags.CD if cd else dns.flags.AD
    token=base64.urlsafe_b64encode(q.to_wire()).rstrip(b'=').decode()
    r=client.get('https://dns.google/dns-query',params={'dns':token},headers={'Accept':'application/dns-message'})
    r.raise_for_status()
    msg=dns.message.from_wire(r.content)
    if not q.is_response(msg) or msg.flags & dns.flags.TC: raise ValueError('Incomplete DNS response')
    return msg
def get(msg,name,kind,cover=0):
    return next((r for r in msg.answer if r.name==name and r.rdclass==1 and r.rdtype==kind and r.covers==cover),None)
def anchors():
    now=datetime.datetime.now(datetime.timezone.utc)
    for e in ET.parse(root/'anchors.xml').findall('KeyDigest'):
        if datetime.datetime.fromisoformat(e.get('validFrom'))>now: continue
        if e.get('validUntil') and datetime.datetime.fromisoformat(e.get('validUntil'))<=now: continue
        yield dns.rdata.from_text(1,43,' '.join(e.findtext(x) for x in ['KeyTag','Algorithm','DigestType','Digest']))
def match(name,ds,keys):
    return [k for k in keys if k.flags&256 and not k.flags&128 and k.protocol==3 and any(
        d.digest_type in (2,4) and d.key_tag==sec.key_id(k) and d.algorithm==k.algorithm and
        sec.make_ds(name,k,d.digest_type,validating=True)==d for d in ds)]
class Stop(Exception): pass
from proof import denial
def trace(domain,ask=query,kind="A"):
    started=time.monotonic()
    seen=set()
    cache={}
    rows=[]
    while True:
        if domain in seen or len(seen)>=9:
            rows.append([str(domain),'Alias loop' if domain in seen else 'Alias limit','Stopped before repeating a name or exceeding eight CNAME hops.','unknown'])
            break
        seen.add(domain)
        domain=_hop(domain,ask,kind,started,cache,rows)
        if domain is None:break
        if kind=='CNAME':kind='A'
    return rows

def _hop(domain,ask,kind,started,cache,rows):
    def lookup(n,k):
        if time.monotonic()-started>35:step(n,k,"Time budget reached.","unknown")
        if (n,k) not in cache:
            if len(cache)>=64:step(n,k,'Query limit reached.','unknown')
            cache[n,k]=ask(n,k)
        return cache[n,k]
    def step(zone,title,detail,state='ok'):
        rows.append([str(zone),title,detail,state])
        if state!='ok': raise Stop
    def read(zone,kind):
        try: m=lookup(zone,kind)
        except Exception as e: step(zone,kind,'Lookup failed: '+type(e).__name__,'unknown')
        rr=get(m,zone,dns.rdatatype.from_text(kind))
        if not rr:
            step(zone,kind,dns.rcode.to_text(m.rcode())+' · No exact '+kind+' answer. '+'Check the DNSKEY response.','unknown')
        return rr,get(m,zone,46,rr.rdtype)
    def verify(zone,rr,sigs,owner,keys,expanded=False):
        labels=[]
        title=dns.rdatatype.to_text(rr.rdtype)+' · RRSIG'
        if not sigs: step(zone,title,'No covering signature returned.','unknown')
        errors=[];valid=[];unknown=False
        for s in sigs:
            label='#'+str(s.key_tag)
            try:
                if s.signer!=owner or not rr.name.is_subdomain(owner) or not (len(owner.labels)-1<=s.labels<=len(rr.name.labels)-1) or (not expanded and s.labels!=len(rr.name.labels)-1-int(rr.name.labels[0]==b'*')): raise ValueError('unexpected signer or wildcard')
                sec.validate_rrsig(rr,s,{owner:keys})
                labels.append(s.labels)
                valid.append(label+' valid until '+time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime(s.expiration)))
            except Exception as e:
                if not isinstance(e,(sec.ValidationFailure,ValueError)) or s.algorithm not in (8,10,13,14,15,16): unknown=True
                errors.append(label+' '+(str(e) or type(e).__name__))
        step(zone,title,'Signer '+str(owner)+' · '+' · '.join(valid+errors),'ok' if valid else 'unknown' if unknown else 'bad')
        return max(labels)
    def prove(msg,q,t,wild=None):
        proofs=[]
        for rr in msg.authority:
            if rr.rdtype not in (47,50) or rr.rdclass!=1:continue
            if not rr.name.is_subdomain(owner):continue
            if len(proofs)>=12:step(q,'Denial','Proof limit reached','unknown')
            sig=next((a for a in msg.authority if a.name==rr.name and a.rdtype==46 and a.covers==rr.rdtype and a.rdclass==1),None)
            if sig and not any(s.signer==owner for s in sig):continue
            verify(q,rr,sig,owner,keys)
            proofs.append(rr)
        result=denial(q,owner,t,proofs,wild)
        family='NSEC3' if any(r.rdtype==50 for r in proofs) else 'NSEC'
        if result and result.startswith('opt-out'):
            if not wild and msg.rcode()!=(3 if result.endswith('NXDOMAIN') else 0):
                step(q,'NSEC3','Response code conflicts with proof.','unknown')
            step(q,'NSEC3 · '+result,'Signed closest-encloser evidence and an opt-out interval allow an omitted unsigned delegation. This answer cannot be authenticated as secure.','insecure')
        if not result:step(q,'Denial proof','Missing or insufficient signed evidence for '+str(q),'unknown')
        if result=='unsigned':step(q,family+' · unsigned','Parent proves an NS delegation without DS. Trust ends here.','insecure')
        if not wild and msg.rcode()!=(3 if result=='NXDOMAIN' else 0):step(q,'Denial proof','Response code conflicts with proof.','unknown')
        return family,result
    try:
        owner=dns.name.root
        ds=list(anchors())
        keys,sigs=read(owner,'DNSKEY')
        for i in range(1,len(domain.labels)+1):
            zone=dns.name.Name(domain.labels[-i:])
            if i>1:
                m=lookup(zone,'DS')
                ds=get(m,zone,43)
                if not ds:
                    # A later signed DS or final RRset must still chain to owner.
                    if m.rcode() not in (0,3):step(zone,'DS',dns.rcode.to_text(m.rcode()),'unknown')
                    if get(m,zone,5) or m.rcode()==3:break
                    if zone==domain:
                        # A signed terminal answer can establish its own wildcard proof.
                        final=lookup(domain,kind)
                        if get(final,domain,5) or get(final,domain,dns.rdatatype.from_text(kind)):
                            if any(r.rdtype==46 and r.name==domain and any(x.signer==owner for x in r) for r in final.answer):
                                rows.append([str(zone),'No DS returned','Verify the answer with '+str(owner),'skip'])
                                break
                    auth=[r for r in m.authority if r.rdtype in (47,50)]
                    if auth:
                        family,outcome=prove(m,zone,43)
                        step(zone,family+' · no DS','No zone cut here. Continue with '+str(owner))
                    else:
                        rows.append([str(zone),'No DS returned','Checking the next signed record against '+str(owner),'skip'])
                    continue
                proof=get(m,zone,46,43)
                verify(zone,ds,proof,owner,keys)
                keys,sigs=read(zone,'DNSKEY')
            trusted=match(zone,ds,keys)
            desc='DS '+', '.join('#%s (alg %s, digest %s)'%(d.key_tag,int(d.algorithm),int(d.digest_type)) for d in ds)
            if not trusted:
                unsupported=any(d.digest_type not in (2,4) for d in ds)
                step(zone,'DS → DNSKEY',desc+' · Published keys '+', '.join('#'+str(sec.key_id(k)) for k in keys)+(' · Unsupported digest present.' if unsupported else ' · No matching digest.'),'unknown' if unsupported else 'bad')
            step(zone,'IANA → root KSK' if i==1 else 'DS → DNSKEY',desc+' · Matched '+', '.join(('#%s '%sec.key_id(k))+('KSK / SEP' if k.flags&1 else 'zone key') for k in trusted))
            verify(zone,keys,sigs,zone,dns.rrset.from_rdata_list(zone,keys.ttl,trusted))
            owner=zone
        m=lookup(domain,kind)
        if m.rcode() not in (0,3):step(domain,kind,dns.rcode.to_text(m.rcode()),'unknown')
        t=dns.rdatatype.from_text(kind)
        rr=get(m,domain,t) or get(m,domain,5)
        if rr:
            if rr.rdtype==5:
                # Isolate alias proofs from the target's authority section.
                alias=lookup(domain,'CNAME')
                if get(alias,domain,5)!=rr or len(rr)!=1:step(domain,'CNAME','Alias changed during lookup. Retry.','unknown')
                m=alias
            if m.rcode()!=0:step(domain,kind,'Unexpected response code for positive data.','unknown')
            count=verify(domain,rr,get(m,domain,46,rr.rdtype),owner,keys,True)
            if count<len(domain.labels)-1:
                ce=dns.name.Name(domain.labels[-count-1:])
                family,_=prove(m,domain,t,ce)
                step(domain,family+' · wildcard','Signed source *.'+str(ce)+' · Next closer name excluded.')
            if rr.rdtype==5:
                target=rr[0].target.canonicalize()
                step(domain,'CNAME verified','→ '+str(target)+' · Checking '+('A' if kind=='CNAME' else kind)+' from the root.')
                return target
            step(domain,kind+' verified',', '.join(map(str,rr))[:500])
        else:
            family,outcome=prove(m,domain,t)
            step(domain,family+' · '+outcome,'Name does not exist.' if outcome=='NXDOMAIN' else 'Signed denial of '+kind+' data.')
    except Stop: pass
    except Exception as e:rows.append([str(domain),'Incomplete',type(e).__name__+' · Unable to finish validation.','unknown'])
    return None

# Per-process admission control for a single threaded-worker pool.
lock=threading.Lock()
tokens=40.0
last=time.monotonic()
def application(env,start_response):
    global tokens,last
    def reply(status,data,html=False):
        start_response(status,[('Access-Control-Allow-Origin','https://sidankkirsten.github.io'),('Content-Type','text/html; charset=utf-8' if html else 'application/json'),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer'),('Content-Security-Policy',"default-src 'none'; connect-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")])
        return [data if html else json.dumps(data).encode()]
    path=env['PATH_INFO']
    if env['REQUEST_METHOD'] not in ('GET','HEAD'):return reply('405 Method Not Allowed','GET only')
    if path=='/':return reply('200 OK',(root/'index.html').read_bytes(),True)
    if path=='/healthz':return reply('200 OK',{'ok':True})
    if path not in ('/quick','/trace'):return reply('404 Not Found','Not found')
    args=parse_qs(env.get('QUERY_STRING',''))
    n=args.get('zone',[''])[0].lower().removesuffix('.')
    kind=args.get('type',['A'])[0]
    if kind not in ('A','AAAA','SOA','MX','TXT','CNAME','NS') or len(n)>253 or not re.fullmatch(r'(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.){0,126}(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})',n):
        return reply('400 Bad Request','Enter a valid public DNS name and record type.')
    with lock:
        now=time.monotonic()
        tokens=min(40,tokens+now-last)
        last=now
        if tokens<1 or not slots.acquire(False):return reply('429 Too Many Requests','Busy. Retry shortly.')
        tokens-=1
    try:
        name=dns.name.from_text(n)
        if path=='/quick':
            m=query(name,kind,False)
            result=dns.rcode.to_text(m.rcode())+' · AD '+('set' if m.flags&dns.flags.AD else 'not set')
        else:result=trace(name,kind=kind)
        return reply('200 OK',result)
    except Exception:return reply('502 Bad Gateway','Resolver unavailable. Retry shortly.')
    finally:slots.release()
