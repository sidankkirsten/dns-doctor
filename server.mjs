import http from 'node:http'
import {readFileSync} from 'node:fs'
import {isIP} from 'node:net'
import {pathToFileURL} from 'node:url'
const page=readFileSync(new URL('./index.html',import.meta.url))
const providers={Google:'https://dns.google/resolve',Cloudflare:'https://cloudflare-dns.com/dns-query'}
const types={A:1,AAAA:28,CNAME:5,TXT:16}
export function normalize(s){
  const n=s.trim().toLowerCase().replace(/\.$/,'')
  return n.length<=253 && !isIP(n) && /\.[a-z]{2,63}$/.test(n) &&
    n.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)) ? n : ''
}
async function query(name,provider,type,request){
  const start=performance.now()
  const result={provider,type,values:[],status:'Unavailable'}
  try{
    const response=await request(providers[provider]+'?name='+name+'&type='+type,{
      headers:{accept:'application/dns-json'},redirect:'error',signal:AbortSignal.timeout(4000)})
    if(!response.ok){await response.body?.cancel();throw Error()}
    const data=await response.json()
    if(data.TC || !Number.isInteger(data.Status))throw Error()
    const records=(data.Answer||[]).filter(r=>r.type===types[type] &&
      r.name.toLowerCase().replace(/\.$/,'')===name)
    if(data.Status===0){
      result.values=[...new Set(records.map(r=>type==='TXT'?r.data.replace(/^"|"$/g,'').replace(/"\s+"/g,''):r.data.toLowerCase().replace(/\.$/,'')))].sort()
      result.ttl=records.length?Math.min(...records.map(r=>r.TTL)):null
      result.status=records.length?'Answer':'No record'
    }else result.status=({2:'SERVFAIL',3:'NXDOMAIN',5:'Refused'})[data.Status]||'DNS error'
  }catch(e){if(e.name==='TimeoutError')result.status='Timeout'}
  return {...result,ms:Math.round(performance.now()-start)}
}
export function create(request=fetch){
  let active=0,tokens=12,last=performance.now()
  const server=http.createServer(async(req,res)=>{
    res.setHeader('Cache-Control','no-store')
    res.setHeader('X-Content-Type-Options','nosniff')
    const send=(code,data)=>res.writeHead(code,{'Content-Type':'application/json'}).end(JSON.stringify(data))
    if(req.method!=='GET')return send(405,'GET only')
    if(req.url==='/')return res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'}).end(page)
    if(req.url==='/healthz')return send(200,{ok:true})
    if(!req.url.startsWith('/check?'))return send(404,'Unknown route')
    const name=normalize(new URLSearchParams(req.url.slice(7)).get('name')||'')
    if(!name)return send(400,'Enter a hostname such as app.example.com without a protocol, path or port.')
    const now=performance.now()
    tokens=Math.min(12,tokens+(now-last)/3000);last=now
    if(active>=3||tokens<1){res.setHeader('Retry-After','5');return send(429,'Capacity reached. Try again in five seconds.')}
    tokens--;active++
    try{
      const rows=await Promise.all(Object.keys(types).flatMap(t=>Object.keys(providers).map(p=>query(name,p,t,request))))
      send(200,{name,time:new Date().toISOString(),rows})
    }finally{active--}
  })
  server.maxConnections=100
  return server
}
if(import.meta.url===pathToFileURL(process.argv[1]).href)create().listen(Number(process.env.PORT||3000),'0.0.0.0')
