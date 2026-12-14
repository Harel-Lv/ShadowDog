import { celebrate } from '../victory.js';
import { skins } from '../skins.js';
import { ROUND_MS } from './rules.js';
import { PLAYER_CONFIG } from '../player.js';
import { seriesWinner } from './game.js';

const playerLabel = (player, localId) => player.name + (player.id === localId ? ' (YOU)' : '');
const skinName = (player) => skins.find(({ id }) => id === player.skin)?.name;
const points = (player) => player.score;

export class RaceStandings {
  constructor() {
    this.progress = document.getElementById('race-progress');
    this.progressRows = document.getElementById('progress-runners');
    this.lead = document.getElementById('race-lead');
    this.result = document.getElementById('race-result');
    this.title = document.getElementById('result-title');
    this.reason = document.getElementById('result-reason');
    this.scores = document.getElementById('result-scores');
    document.getElementById('race-finish-label').textContent = '90 seconds';
    this.rows = [0, 1].map(() => this.createProgressRow());
    this.reset();
  }

  reset() {
    this.stopCelebration?.();
    this.stopCelebration = null;
    this.progress.hidden = true;
    this.result.hidden = true;
    this.resultRound = null;
  }

  createProgressRow() {
    const row = document.createElement('div');
    row.className = 'progress-row';
    const label = document.createElement('span');
    const track = document.createElement('div');
    track.className = 'progress-track';
    track.setAttribute('role', 'meter');
    track.setAttribute('aria-valuemin', '0');
    track.setAttribute('aria-valuemax', '100');
    const marker = document.createElement('canvas');
    marker.width = 40;
    marker.height = 37;
    marker.setAttribute('aria-hidden', 'true');
    marker.className = 'progress-marker';
    track.append(marker);
    row.append(label, track);
    this.progressRows.append(row);
    return { row, label, track, marker, skin: null };
  }

  update(state, localId) {
    const players = [...state.players].sort((a, b) => Number(b.id === localId) - Number(a.id === localId));
    this.progress.hidden = players.length < 2 || !['countdown', 'racing', 'finished'].includes(state.phase);
    if (!this.progress.hidden) this.updateProgress(players, localId, state);
    if (state.phase === 'finished' && this.resultRound !== state.round) {
      this.resultRound = state.round;
      this.showResult(state, players, localId);
    }
    if (this.resultRound !== null && ['countdown', 'racing'].includes(state.phase)) {
      this.stopCelebration?.();
      this.stopCelebration = null;
      this.resultRound = null;
    }
    this.result.hidden = this.resultRound === null;
    return !this.result.hidden;
  }

  updateProgress(players, localId, state) {
    const phase = state.phase;
    document.getElementById('race-finish-label').textContent = `${Math.max(0, Math.ceil((ROUND_MS - state.elapsedMs) / 1000))} s left`;
    const maximum = Math.max(100, ...players.map(points));
    const [first, second] = players;
    const gap = points(first) - points(second);
    const leader = gap > 0 ? first : second;
    const lead = phase === 'finished' ? 'Final scores' : gap === 0 ? 'Neck and neck' : leader.id === localId ?
      `You lead by ${Math.abs(gap)} pts` : `${leader.name} leads by ${Math.abs(gap)} pts`;
    if (this.lead.textContent !== lead) this.lead.textContent = lead;
    players.forEach((player, index) => {
      const entry = this.rows[index];
      const { row, label, track, marker } = entry;
      const name = playerLabel(player, localId);
      const score = points(player);
      const text = `${name} · ${score} pts${player.lives === 0 ? ' · Out' : ''}`;
      if (label.textContent !== text) {
        label.textContent = text;
        track.setAttribute('aria-label', name);
        track.setAttribute('aria-valuenow', String(score));
        track.setAttribute('aria-valuetext', `${score} pts`);
      }
      track.setAttribute('aria-valuemax', String(maximum));
      row.dataset.slot = player.slot;
      row.classList.toggle('eliminated', player.lives === 0);
      if (player.lives === 0) track.setAttribute('aria-valuetext', `${score} pts, eliminated`);
      const image = document.getElementById(player.skin);
      if (entry.skin !== player.skin && image?.naturalWidth) {
        const { width, height } = PLAYER_CONFIG;
        const ctx = marker.getContext('2d');
        ctx.clearRect(0, 0, marker.width, marker.height);
        ctx.drawImage(image, 0, 5 * height, width, height, 0, 0, marker.width, marker.height);
        entry.skin = player.skin;
      }
      track.style.setProperty('--progress', `${score / maximum * 100}%`);
    });
  }

  showResult(state, players, localId) {
    const winner = state.winners.length === 1 && players.find(({ id }) => id === state.winners[0]);
    const champion = seriesWinner(state);
    document.getElementById('series-result').textContent = champion ?
      `${champion.name} wins the series! Choose Play again to start a new series.` : 'Series continues · First to 2 wins';
    document.getElementById('series-result').hidden = false;
    this.title.textContent = winner ? (winner.id === localId ? 'You win!' : `${winner.name} wins!`) : 'Draw';
    this.stopCelebration?.();
    this.stopCelebration = winner ? celebrate(document.getElementById('victory'), winner.skin) : null;
    if (state.reason === 'disconnect') {
      this.reason.textContent = winner ? `${winner.name} wins because the opponent did not reconnect within 10 seconds.` :
        'The round ended because both runners disconnected.';
    } else {
      this.reason.textContent = winner ? `${winner.name} (${skinName(winner)}) earned the highest score.` :
        'Both runners earned the same score.';
    }
    this.scores.replaceChildren(...players.map((player) => {
      const row = document.createElement('div');
      row.dataset.slot = player.slot;
      const name = document.createElement('dt');
      name.textContent = `${playerLabel(player, localId)} · ${skinName(player)}`;
      if (state.winners.includes(player.id)) row.dataset.winner = 'true';
      const score = document.createElement('dd');
      score.textContent = `${points(player)} pts`;
      row.append(name, score);
      return row;
    }));
  }
}
