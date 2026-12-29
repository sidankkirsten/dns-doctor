"""Denial semantics over previously authenticated, same-zone RRsets."""
import dns.name, dns.dnssec, dns.rdatatype, base64
def has(r,t):
    w,b=divmod(t,256)
    return any(i==w and b//8<len(bits) and bits[b//8] & (128>>(b%8)) for i,bits in r.windows)
def between(a,x,b):
    return a<x<b if a<b else x>a or x<b
def nodata(record,t):
    if has(record,t) or has(record,5): return None
    if has(record,2) and not has(record,6):
        return 'unsigned' if t==43 else None
    return 'NODATA'
def ancestors(q,z):
    while q.is_subdomain(z):
        yield q
        if q==z:break
        q=q.parent()
def denial(q,z,t,rrsets,wild=None):
    # For wildcard expansion prove the next closer name does not exist.
    path=list(ancestors(q,z))
    if not path:return None
    ns={rr.name:rr[0] for rr in rrsets if rr.rdtype==47 and len(rr)==1 and rr.name.is_subdomain(z) and rr[0].next.is_subdomain(z)}
    if ns:
        def cover(n):
            for a,r in ns.items():
                if n.is_subdomain(a) and (has(r,39) or (has(r,2) and not has(r,6))):continue
                if between(a,n,r.next):return r
        if q in ns:return None if wild else nodata(ns[q],t)
        if wild:
            if wild not in path[1:]:return None
            closer=path[path.index(wild)-1]
            evidence=cover(closer)
            return 'wildcard' if evidence and not evidence.next.is_subdomain(closer) else None
        r=cover(q)
        if not r:return None
        if r.next.is_subdomain(q):return 'NODATA'
        endpoints=list(ns)+[x.next for x in ns.values()]
        ce=next(n for n in path[1:] if any(x.is_subdomain(n) for x in endpoints))
        star=dns.name.from_text('*',origin=ce)
        if star in ns:return 'wildcard NODATA' if nodata(ns[star],t)=='NODATA' else None
        w=cover(star)
        if w and not w.next.is_subdomain(star):return 'NXDOMAIN'
        return None
    groups={}
    for rr in rrsets:
        if rr.rdtype!=50 or len(rr)!=1 or rr.name.parent()!=z:continue
        r=rr[0]
        if r.algorithm!=1 or r.iterations>150 or r.flags & ~1 or len(r.next)!=20:continue
        label=rr.name.labels[0].decode('ascii').upper()
        if len(label)!=32 or any(c not in '0123456789ABCDEFGHIJKLMNOPQRSTUV' for c in label):continue
        groups.setdefault((r.salt,r.iterations),{})[label]=r
    for (salt,it),records in list(groups.items())[:3]:
        def h(n):return dns.dnssec.nsec3_hash(n,salt,it,1)
        def covering(n):
            x=h(n)
            if x in records:return None
            for a,r in records.items():
                end=base64.b32encode(r.next).decode().translate(str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567','0123456789ABCDEFGHIJKLMNOPQRSTUV'))
                if between(a,x,end):return r
        if h(q) in records:return None if wild else nodata(records[h(q)],t)
        ce=wild or next((n for n in path[1:] if h(n) in records),None)
        if ce not in path[1:]:continue
        if not wild:
            r=records[h(ce)]
            if has(r,39) or (has(r,2) and not has(r,6)):continue
        nc=covering(path[path.index(ce)-1])
        if not nc:continue
        opt=bool(nc.flags&1)
        if wild:return 'opt-out wildcard' if opt else 'wildcard'
        if t==43 and opt:return 'opt-out DS'
        star=dns.name.from_text('*',origin=ce)
        if h(star) in records:
            if nodata(records[h(star)],t)!='NODATA':continue
            return 'opt-out wildcard NODATA' if opt else 'wildcard NODATA'
        w=covering(star)
        if w:return 'opt-out NXDOMAIN' if opt or w.flags&1 else 'NXDOMAIN'
    return None
