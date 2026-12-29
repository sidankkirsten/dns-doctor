"""Offline test zone. No changes to the application's trust anchors."""
import unittest
from unittest.mock import patch
import dns.message, dns.name, dns.rrset, dns.dnssec as sec
from cryptography.hazmat.primitives.asymmetric import ec
import app
from proof import denial

name=dns.name.from_text
root=name('.')
zone=name('test.')
def rr(n,t,data):
    return dns.rrset.from_text(n,300,'IN',t,data)

class Checks(unittest.TestCase):
    def setUp(self):
        self.db={}
        self.key=ec.generate_private_key(ec.SECP256R1())
        self.pub=sec.make_dnskey(self.key.public_key(),13,flags=257)
        self.ds=sec.make_ds(root,self.pub,2)
        self.add(root,'DNSKEY',str(self.pub),root)
        self.add(zone,'DS',str(sec.make_ds(zone,self.pub,2)),root)
        self.add(zone,'DNSKEY',str(self.pub),zone)
    def signed(self,r,owner):
        sig=sec.sign(r,self.key,owner,self.pub,lifetime=600)
        return [r,dns.rrset.from_rdata(r.name,300,sig)]
    def add(self,n,t,data,owner=zone):
        m=dns.message.Message()
        m.answer=self.signed(rr(n,t,data),owner)
        self.db[n,t]=m
        return m
    def runtrace(self,n):
        with patch.object(app,'anchors',return_value=[self.ds]):
            return app.trace(name(n),lambda n,t:self.db.get((n,t),dns.message.Message()))
    def wildcard(self,proof):
        q=name('a.b.test.')
        m=self.add(name('*.test.'),'A','192.0.2.1')
        for r in m.answer:r.name=q
        self.db[q,'A']=m
        if proof:m.authority=self.signed(proof,zone)
        return self.runtrace(str(q))
    def test_nsec_wild(self):
        self.assertEqual(self.wildcard(rr('a.test.','NSEC','c.test. A RRSIG NSEC'))[-1][-1],'ok')
    def test_no_proof(self):
        self.assertEqual(self.wildcard(None)[-1][-1],'unknown')
    def test_closer_exists(self):
        self.assertEqual(self.wildcard(rr('a.test.','NSEC','x.b.test. A RRSIG NSEC'))[-1][-1],'unknown')
    def n3(self,opt):
        h=sec.nsec3_hash(zone,b'',0,1)
        return rr(h+'.test.','NSEC3',f'1 {opt} 0 - {h} SOA NS DNSKEY RRSIG')
    def test_nsec3_wild(self):
        self.assertEqual(self.wildcard(self.n3(0))[-1][-1],'ok')
    def test_nsec3_optout_wild(self):
        self.assertEqual(self.wildcard(self.n3(1))[-1][-1],'insecure')
    def test_nsec3_optout_ds(self):
        self.assertEqual(denial(name('a.test.'),zone,43,[self.n3(1)]),'opt-out DS')
    def alias(self,a,b):
        m=self.add(name(a),'CNAME',b)
        self.db[name(a),'A']=m
    def test_two_aliases(self):
        self.alias('one.test.','two.test.')
        self.alias('two.test.','three.test.')
        self.add(name('three.test.'),'A','192.0.2.5')
        rows=self.runtrace('one.test.')
        self.assertEqual(rows[-1][:2],['three.test.','A verified'])
        self.assertEqual(sum(r[1]=='CNAME verified' for r in rows),2)
    def test_loop(self):
        self.alias('one.test.','two.test.')
        self.alias('two.test.','one.test.')
        self.assertEqual(self.runtrace('one.test.')[-1][1],'Alias loop')
    def test_missing_target_signature(self):
        self.alias('one.test.','two.test.')
        self.add(name('two.test.'),'A','192.0.2.5').answer.pop()
        self.assertEqual(self.runtrace('one.test.')[-1][-1],'unknown')
