import { verifyReplay } from './verify.mjs';
import { RULES_VERSION } from '../../client/race/rules.js';

const headers = {
  'Content-Type': 'application/json', 'Cache-Control': 'no-store',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
};
const json = (data, status = 200) => new Response(JSON.stringify(data), {status, headers});
const hash = async value => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))), n=>n.toString(16).padStart(2,'0')).join('');
const seed = 0x5ad0d09;

async function profile(request, db) {
  const token = request.headers.get('Authorization')?.replace(/^Bearer /, '');
  if (!token || token.length > 200) return null;
  return db.prepare('SELECT id, name FROM profiles WHERE secret_hash = ?').bind(await hash(token)).first();
}
async function limited(request, db, action, limit, windowMs) {
  const key = await hash((request.headers.get('cf-connecting-ip') || 'unknown') + ':' + action);
  const bucket = Math.floor(Date.now() / windowMs);
  const row = await db.prepare('INSERT INTO rate_limits (id, bucket, hits) VALUES (?, ?, 1) ON CONFLICT(id) DO UPDATE SET hits = CASE WHEN bucket = excluded.bucket THEN hits + 1 ELSE 1 END, bucket = excluded.bucket RETURNING hits').bind(key,bucket).first();
  return row.hits > limit;
}
export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null,{status:204,headers});
    try {
      const url = new URL(request.url), db = env.DB;
      if (url.pathname === '/health') return json({ok:true,rules:RULES_VERSION});
      if (request.method === 'GET' && url.pathname === '/challenge') return json({seed,rules:RULES_VERSION,durationMs:90000});
      if (request.method === 'GET' && url.pathname === '/scores') {
        const now = new Date();
        const monday = Date.UTC(now.getUTCFullYear(),now.getUTCMonth(),now.getUTCDate() - (now.getUTCDay()+6)%7);
        const since = url.searchParams.get('period') === 'week' ? monday : 0;
        const rows = await db.prepare('SELECT p.id, p.name, MAX(r.score) AS score FROM runs r JOIN profiles p ON p.id = r.profile_id WHERE r.completed_at >= ? AND r.rules = ? GROUP BY p.id ORDER BY score DESC, MIN(r.completed_at) ASC, p.id ASC LIMIT 50').bind(since,RULES_VERSION).all();
        return json({rows:rows.results, rules:RULES_VERSION});
      }
      if (request.method !== 'POST') return json({error:'Not found'},404);
      if (Number(request.headers.get('Content-Length') || 0) > 80000) return json({error:'Request too large'},413);
      const text = await request.text();
      if (text.length > 80000) return json({error:'Request too large'},413);
      let data;
      try {data=JSON.parse(text)} catch {return json({error:'Invalid JSON'},400)}
      if (!data || typeof data !== 'object') return json({error:'Invalid request'},400);
      if (url.pathname === '/relay') {
        // Keep only the most recent encrypted frame in each direction.
        const { channel, side, frame } = data;
        if (typeof channel !== 'string' || !/^[a-f0-9]{64}$/.test(channel) ||
            ![0, 1].includes(side) || typeof frame !== 'string' ||
            !/^[A-Za-z0-9+/=]{20,65000}$/.test(frame)) return json({error:'Invalid frame'},400);
        if (await limited(request,db,'relay',2400,60000)) return json({error:'Try later'},429);
        const now = Date.now();
        if (Math.random() < 0.025) {
          await db.prepare('DELETE FROM relay_frames WHERE updated < ?').bind(now-30000).run();
        }
        const row = await db.prepare(`
          INSERT INTO relay_frames(channel,frame,updated) VALUES (?,?,?)
          ON CONFLICT(channel) DO UPDATE SET frame=excluded.frame, updated=excluded.updated
          RETURNING (SELECT frame FROM relay_frames WHERE channel=? AND updated>?) AS remote
        `).bind(channel+side,frame,now,channel+(1-side),now-4000).first();
        return json({frame:row.remote});
      }
      if (url.pathname === '/profiles') {
        if (await limited(request,db,'profiles',120,3600000)) return json({error:'Please try again later'},429);
        const name = String(data.name || '').trim().slice(0,32);
        if (!name) return json({error:'A display name is required'},400);
        const id=crypto.randomUUID(),token=crypto.randomUUID()+crypto.randomUUID();
        await db.prepare('INSERT INTO profiles(id, secret_hash, name) VALUES (?, ?, ?)').bind(id,await hash(token),name).run();
        return json({id,token});
      }
      const user = await profile(request,db);
      if (!user) return json({error:'Sign in to your player profile again'},401);
      if (url.pathname === '/runs') {
        if (await limited(request,db,'start:'+user.id,10,60000)) return json({error:'Please try again shortly'},429);
        const id=crypto.randomUUID(),now=Date.now();
        await db.prepare('INSERT INTO tickets(id,profile_id,seed,started_at,expires_at) VALUES (?, ?, ?, ?, ?)').bind(id,user.id,seed,now,now+900000).run();
        return json({id,seed,rules:RULES_VERSION});
      }
      if (url.pathname === '/submit') {
        if (await limited(request,db,'submit:'+user.id,15,60000)) return json({error:'Please try again shortly'},429);
        if (typeof data.ticket !== 'string') return json({error:'Invalid ticket'},400);
        const ticket=await db.prepare('SELECT * FROM tickets WHERE id = ? AND profile_id = ?').bind(data.ticket,user.id).first();
        if (!ticket || ticket.expires_at < Date.now()) return json({error:'This run has expired'},400);
        const prior=await db.prepare('SELECT score FROM runs WHERE id = ?').bind(ticket.id).first();
        if (prior) return json({saved:true,score:prior.score});
        let result;
        try { result=verifyReplay(ticket.seed,data.replay) } catch(error) { return json({error:error.message},400) }
        if (Date.now()-ticket.started_at+1000 < result.durationMs) return json({error:'Run finished too quickly'},400);
        await db.prepare('INSERT OR IGNORE INTO runs(id, profile_id, score, completed_at, rules) VALUES (?, ?, ?, ?, ?)').bind(ticket.id,user.id,result.score,Date.now(),RULES_VERSION).run();
        return json({saved:true,score:result.score});
      }
      return json({error:'Not found'},404);
    } catch(error) {
      console.error('Leaderboard request failed',error);
      return json({error:'Leaderboard temporarily unavailable'},503);
    }
  }
};
