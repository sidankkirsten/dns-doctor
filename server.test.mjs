import test from 'node:test'
import assert from 'node:assert/strict'
import {create,normalize} from './server.mjs'
import {readFileSync} from 'node:fs'
test('browser script parses',()=>new Function(readFileSync('index.html','utf8').split('<script>')[1].split('</script>')[0]))
test('hostname boundary',()=>{
  assert.equal(normalize(' Example.COM. '),'example.com')
  for(const bad of ['localhost','a..com','127.0.0.1','http://example.com','x.org?name=a','-a.com','x'.repeat(64)+'.com'])assert.equal(normalize(bad),'')
})
function check(server){
  return new Promise(resolve=>server.emit('request',{url:'/check?name=example.com',method:'GET'},{
    setHeader(){},writeHead(code){return {end:body=>resolve([code,JSON.parse(body)])}}
  }))
}
test('exact owner, negative responses and failures',async()=>{
  const server=create(async url=>{
    if(url.endsWith('AAAA'))throw Error()
    return Response.json({Status:url.endsWith('TXT')?3:0,Answer:['other.com.','example.com.'].map(name=>({name,type:1,TTL:42,data:'192.0.2.1'}))})
  })
  const [,data]=await check(server)
  assert.deepEqual(data.rows.map(x=>x.status),['Answer','Answer','Unavailable','Unavailable','No record','No record','NXDOMAIN','NXDOMAIN'])
  assert.equal(data.rows[0].ttl,42)
})
test('reject excess work and recover slots',async()=>{
  let count=0,release
  const gate=new Promise(resolve=>release=resolve)
  const server=create(async()=>{count++;await gate;return Response.json({Status:0})})
  const jobs=[check(server),check(server),check(server)]
  assert.equal((await check(server))[0],429)
  assert.equal(count,24)
  release();await Promise.all(jobs)
  assert.equal((await check(server))[0],200)
})
