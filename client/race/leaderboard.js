import { browserStorage } from '../platform.js';
import { RULES_VERSION } from './rules.js';

const API = 'https://shadowdog-global-scores.nearbyknot5.chatgpt.site';
async function request(path, body, token) {
  const response = await fetch(API + path, {
    method: body ? 'POST' : 'GET',
    headers: {'Content-Type': 'application/json', ...(token ? {Authorization: 'Bearer ' + token} : {})},
    ...(body ? {body: JSON.stringify(body)} : {}),
    signal: AbortSignal.timeout(10000),
  });
  const data = await response.json();
  if (!response.ok) throw Error(data.error || 'Leaderboard unavailable');
  return data;
}
export class GlobalLeaderboard {
  constructor() {
    this.runs = new Map();
    this.status = document.getElementById('ranking-status');
    this.period = 'all';
    this.requestSequence = 0;
    this.profilePromise = null;
    document.getElementById('scores-period').addEventListener('change', (event) => {
      this.period = event.target.value;
      this.refresh();
    });
    document.getElementById('scores-refresh').addEventListener('click', () => this.refresh());
    document.getElementById('ranking-retry').addEventListener('click', () => {
      for (const run of this.runs.values()) if (run.state === 'failed') run.state = 'ready';
    });
    this.refresh();
  }
  async profile(name, playerId) {
    const key = 'shadowdog_ranked_profile_' + playerId;
    let saved;
    try {saved=JSON.parse(browserStorage.getItem(key) || 'null')} catch { /* Recreate damaged local identity. */ }
    if (saved?.token && saved?.id) return saved;
    const created = await request('/profiles', {name});
    browserStorage.setItem(key, JSON.stringify(created));
    return created;
  }
  observe(session, state) {
    const player = state.players.find((p) => p.id === session.localId);
    if (!player) return;
    if (['countdown', 'racing'].includes(state.phase) && !this.runs.has(state.round)) {
      const run={state:'starting',round:state.round,playerId:player.id};
      this.runs.set(state.round,run);
      // Keep only a small number of recent rounds and pending submissions.
      for (const [round, previous] of this.runs) {
        if (round < state.round - 2 && previous.state !== 'saving') this.runs.delete(round);
      }
      this.begin(run, player, state.seed);
    }
    for (const run of this.runs.values()) {
      const replay=session.roundReplays.get(`${run.round}:${run.playerId}`);
      if (run.state === 'ready' && replay) {
        if (state.round === run.round && state.reason === 'disconnect' && player.lives > 0) {
          run.state='unranked';
          this.status.textContent='Global ranking counts full 90-second runs or runs ending in elimination.';
        } else this.save(run,replay);
      }
    }
    if (state.phase === 'finished') {
      const run=this.runs.get(state.round);
      if (!run || (run.state === 'ready' && !session.roundReplays.has(`${state.round}:${player.id}`))) {
        this.status.textContent='Global score unavailable for this round after a host change or late join.';
      }
    }
  }
  async begin(run, player, seed) {
    try {
      this.profilePromise ??= this.profile(player.name,player.id);
      run.profile=await this.profilePromise;
      run.ticket=await request('/runs', {}, run.profile.token);
      if (run.ticket.seed !== seed || run.ticket.rules !== RULES_VERSION) throw Error('This round uses different ranking rules');
      run.state='ready';
      this.status.textContent='Global ranking enabled · Your display name and verified personal best are public. Player profile is saved in this browser.';
    } catch(error) {
      run.state='unranked';
      this.profilePromise=null;
      this.status.textContent='Playing locally · Global ranking unavailable: ' + error.message;
    }
  }
  async save(run,replay) {
    run.state='saving';
    this.status.textContent='Verifying your score…';
    try {
      const result=await request('/submit',{ticket:run.ticket.id,replay},run.profile.token);
      run.state='saved';
      this.status.textContent=`Verified score saved: ${result.score} pts`;
      document.getElementById('ranking-retry').hidden=true;
      this.refresh();
    } catch(error) {
      run.state='failed';
      this.status.textContent='Score was not saved: ' + error.message;
      document.getElementById('ranking-retry').hidden=false;
    }
  }
  reset() {
    this.runs.clear();
    this.profilePromise=null;
  }
  async refresh() {
    const sequence=++this.requestSequence;
    const output=document.getElementById('global-scores');
    const notice=document.getElementById('leaderboard-status');
    notice.textContent='Loading scores…';
    try {
      const data=await request('/scores?period='+this.period);
      if (sequence !== this.requestSequence) return;
      output.replaceChildren(...data.rows.map((row,index)=>{
        const item=document.createElement('li'), name=document.createElement('span'),score=document.createElement('strong');
        name.textContent=`${index+1}. ${row.name}`;
        score.textContent=`${row.score} pts`;
        item.append(name,score);
        return item;
      }));
      notice.textContent=data.rows.length ? 'Best verified result per player · Hard · 90 seconds' : 'No verified scores yet. Play a round to set the first record.';
    } catch {
      if (sequence !== this.requestSequence) return;
      notice.textContent='Global scores are temporarily unavailable. You can still play.';
    }
  }
}
