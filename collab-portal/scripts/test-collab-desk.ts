// Fully synthetic. Never deploy test credentials or touch real receipt storage.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import * as btc from '@scure/btc-signer'

const admin = randomBytes(32).toString('hex')
Object.assign(process.env, {
  WL_ADMIN_SECRET: admin, WL_USE_MEMORY_STORE: 'true', WL_DISABLE_RATE_LIMIT: 'true',
  WL_HMAC_SECRET: randomBytes(32).toString('hex'), WL_PROJECT_NAME: 'Test',
  WL_REQUIRED_FOLLOW_ACCOUNT: 'TestClub', TWITTERAPI_IO_KEY: 'test', NODE_ENV: 'test',
})
for (const n of ['BLOB_READ_WRITE_TOKEN','VERCEL_ENV','WL_BASE_URL','WL_COLLAB_CUTOFF_ISO']) delete process.env[n]
const tap = () => btc.p2tr(btc.utils.pubSchnorr(randomBytes(32))).address!
const helper = tap()
const [a,b,c,other] = [tap(),tap(),tap(),tap()]
let empty = false, offline = false, joint = false
const txid = () => randomBytes(32).toString('hex')
let external = 0
globalThis.fetch = async input => {
  const u = new URL(String(input))
  external++
  if (u.hostname === 'api.twitterapi.io') {
    if (u.pathname.endsWith('/info')) return Response.json({data:{createdAt:'2020-01-01T00:00:00Z'}})
    if (u.pathname.endsWith('/followers')) return Response.json({ followers: [], has_next_page:false, status:'success' })
    return Response.json({status:'success',data:{following:true}})
  }
  const m=/\/address\/([^/]+)(\/txs)?$/.exec(u.pathname)
  if (!m || offline) return new Response('',{status:503})
  const w=m[1]
  if (!m[2]) return Response.json({ chain_stats: { tx_count: empty && w===a ? 0 : 9, spent_txo_count: 3 } })
  if (w === c) return Response.json([])
  if (joint) return Response.json([{ txid:txid(),status:{confirmed:true},
    vin:[a,b].map(scriptpubkey_address=>({prevout:{scriptpubkey_address}})),
    vout:[{scriptpubkey_address:helper,value:14000}] }])
  return Response.json([
    { txid:txid(),status:{confirmed:true,block_time:1650110000},
      vin:[{prevout:{scriptpubkey_address:helper}}],vout:[{scriptpubkey_address:w,value:15000}] },
    ...(w === b ? [{ txid:txid(),status:{confirmed:true,block_time:1650010000},
      vin:[{prevout:{scriptpubkey_address:w}}],vout:[{scriptpubkey_address:helper,value:9000}] }] : []),
  ])
}
const { mintCollabInviteToken } = await import('../server/wl/collab-invite.js')
const { GET, POST } = await import('../api/wl/collab-drop.js')
const desk = await import('../api/wl/collab-desk.js')
const store = await import('../server/wl/collab-store.js')
const origin='http://127.0.0.1:4319'
const request = (body?:object, bearer=admin, from=origin) => new Request(origin+'/api/wl/collab-desk',{
  method:body?'POST':'GET', headers:{authorization:'Bearer '+bearer,origin:from,'content-type':'application/json'},
  body:body?JSON.stringify(body):undefined,
})
const inbox = async () => {
  const out=await desk.GET(request())
  assert.equal(out.status,200)
  assert.match(out.headers.get('cache-control')!,/no-store/)
  return await out.json()
}
const invite = (max=3) => mintCollabInviteToken({community:'Demo club',rail:'btc',maxSpots:max,strictActivity:true,
  expiresAtIso:new Date(Date.now()+3600000).toISOString()}).token
const post=(token:string,values:object)=>POST(request({token,...values},''))
const receipt=async(token:string)=>(await (await GET(new Request(origin+'/api/wl/collab-drop?t='+token))).json()).receipt
const lock=async (token:string, wallets=[a,b,c], handles=['alpha','bravo','charlie'])=>{
  const rawText=wallets.map((w,i)=>'@'+handles[i]+','+w).join('\n')
  const fundingRequests=wallets.slice(0,2).map((wallet,i)=>({rowNum:i+1,wallet,reason:'mint_help'}))
  const r=await post(token,{proofUrl:'https://example.org/draw?t=private-test#private-test',contactHandle:'@testclub',confirmedOneTime:true,rawText,fundingRequests})
  assert.equal(r.status,200)
  return (await r.json()).receipt
}
const act=(item:any,action:string,reason='',confirm=true)=>desk.POST(request({
  id:item.id,row:item.row,version:item.version,action,reason,confirm,
}))
const token=invite(), foreign=invite()
const first=await lock(token)
assert.equal(first.pendingFunding.length,2)
assert.equal(first.cleanCount,1)
assert.equal((await desk.GET(request(undefined,''))).status,401)
assert.equal((await desk.POST(request({},token))).status,401)
assert.equal((await desk.POST(request({},admin,'https://other.example'))).status,403)
const before=external
const start=await inbox()
assert.equal(external,before)
assert.equal(start.cases.length,2)
const [one,two]=start.cases
const summary=start.partners[0]
assert.equal(summary.id,one.id)
assert.equal(summary.proof,'https://example.org/draw')
assert.ok(!JSON.stringify(start).includes('private-test'))
assert.equal(summary.submittedRows,3)
assert.equal(summary.forFounder,2)
assert.equal(summary.waitingPartner,0)
assert.equal(summary.overCap,false)
assert.ok(!('clean' in summary || 'blocked' in summary))
assert.deepEqual(summary.cutReasons,{})
assert.deepEqual(one.related,[2])
assert.equal(one.evidence[0].sats,15000)
assert.equal(one.evidence[0].outputs,1)
assert.ok(![a,b,c,helper,token,admin].some(x=>JSON.stringify(start).includes(x)))
assert.ok(!JSON.stringify(first).includes(helper))
assert.equal((await act(one,'approve','',false)).status,400)
assert.equal((await act(one,'ask','funding')).status,200)
assert.equal((await act(one,'approve')).status,409)
const waiting=(await inbox()).cases.find((x:any)=>x.row===1)
assert.equal(waiting.state,'waiting')
const pendingSummary=(await inbox()).partners[0]
assert.equal(pendingSummary.forFounder,1)
assert.equal(pendingSummary.waitingPartner,1)
assert.equal((await act(waiting,'approve')).status,400)
assert.equal((await receipt(token)).pendingFunding[0].question,'funding')
const note='A community member covered a mint fee for a different winner.'
const answer=(t:string,n:string)=>post(t,{mode:'review-evidence',rowNum:1,note:n})
assert.equal((await answer(foreign,note)).status,409)
assert.equal((await answer(token,'https://example.org/private')).status,400)
assert.equal((await answer(token,note)).status,200)
assert.equal((await answer(token,note)).status,409)
assert.ok(!JSON.stringify(await receipt(token)).includes(note))
const answered=(await inbox()).cases[0]
assert.equal(answered.state,'answered')
const answeredSummary=(await inbox()).partners[0]
assert.equal(answeredSummary.answered,1)
assert.equal(answeredSummary.forFounder,2)
assert.equal(answeredSummary.waitingPartner,0)
assert.equal(answered.events.at(-1).note,note)
joint=true
assert.equal((await act(answered,'approve')).status,409,'new co-spend needs separate review')
joint=false
assert.equal((await act(two,'decline','unconfirmed')).status,200)
assert.equal((await act(two,'approve')).status,409)
assert.equal((await receipt(token)).blocked[0].declined,true)
assert.equal(await store.lookupDynamicCollabWallet('btc',b),null)
empty=true
assert.equal((await act(answered,'approve')).status,409)
empty=false
offline=true
assert.equal((await act(answered,'approve')).status,503)
offline=false
assert.equal(await store.lookupDynamicCollabWallet('btc',a),null)
assert.equal((await inbox()).cases.length,1)
const attempts=await Promise.all([act(answered,'approve'),act(answered,'approve')])
assert.deepEqual(attempts.map(r=>r.status).sort(),[200,409])
const final=await receipt(token)
assert.equal(final.cleanCount,2)
assert.equal(final.pendingFunding.length,0)
assert.equal((await store.lookupDynamicCollabWallet('btc',a))?.eligible,true)
const listed=await store.listAllCollabDrops()
assert.deepEqual([...listed.btcWallets].sort(),[a,c].sort())
const closed=await inbox()
assert.equal(closed.history.length,2)
assert.ok(closed.history.every((r:any)=>r.id===one.id))
assert.equal(closed.partners[0].waiting,0)
assert.equal(closed.partners[0].excluded,1)
assert.deepEqual(Object.values(closed.partners[0].cutReasons),[1])
assert.equal(closed.partners[0].accepted,2)
const original=await store.getCollabDropRecord(one.id)
assert.equal(original?.blocked.length,2)
assert.equal(original?.blocked[0].reviewLog?.length,3)
assert.ok(!JSON.stringify(final).includes(note))
console.log('PASS · private read, no paid polling, mask, evidence, scope, stale decisions, outage, double approval, eligibility and export')
store.resetCollabStoreForTest()
await lock(invite(),[a,b,c])
await lock(invite(),[other,tap(),tap()],['alpha','delta','echo'])
const dup=(await inbox()).cases.find((x:any)=>x.who==='@alpha')
assert.equal(dup.hold,'OTHER_REQUEST')
assert.equal((await act(dup,'approve')).status,409)
assert.equal(await store.lookupDynamicCollabWallet('btc',a),null)
console.log('PASS · conflicting pending handles held for human review')
