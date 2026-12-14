import { FIELD } from './game.js';

const playerLabel = (player, localId) => player.name + (player.id === localId ? ' (YOU)' : '');
const distance = (player) => Math.floor(player.distance);

export class RaceStandings {
  constructor() {
    this.progress = document.getElementById('race-progress');
    this.progressRows = document.getElementById('progress-runners');
    this.lead = document.getElementById('race-lead');
    this.result = document.getElementById('race-result');
    this.title = document.getElementById('result-title');
    this.reason = document.getElementById('result-reason');
    this.distances = document.getElementById('result-distances');
    document.getElementById('race-finish-label').textContent = `${FIELD.target} m finish`;
    this.rows = [0, 1].map(() => this.createProgressRow());
    this.reset();
  }

  reset() {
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
    track.setAttribute('aria-valuemax', String(FIELD.target));
    const marker = document.createElement('span');
    marker.className = 'progress-marker';
    track.append(marker);
    row.append(label, track);
    this.progressRows.append(row);
    return { row, label, track };
  }

  update(state, localId) {
    const players = [...state.players].sort((a, b) => Number(b.id === localId) - Number(a.id === localId));
    this.progress.hidden = players.length < 2 || !['countdown', 'racing'].includes(state.phase);
    if (!this.progress.hidden) this.updateProgress(players, localId);
    if (state.phase === 'finished' && this.resultRound !== state.round) {
      this.resultRound = state.round;
      this.showResult(state, players, localId);
    }
    if (['countdown', 'racing'].includes(state.phase)) this.resultRound = null;
    this.result.hidden = this.resultRound === null;
    return !this.result.hidden;
  }

  updateProgress(players, localId) {
    const [first, second] = players;
    const gap = distance(first) - distance(second);
    const leader = gap > 0 ? first : second;
    const lead = gap === 0 ? 'Neck and neck' : leader.id === localId ?
      `You lead by ${Math.abs(gap)} m` : `${leader.name} leads by ${Math.abs(gap)} m`;
    if (this.lead.textContent !== lead) this.lead.textContent = lead;
    players.forEach((player, index) => {
      const { row, label, track } = this.rows[index];
      const name = playerLabel(player, localId);
      const meters = distance(player);
      const text = `${name} · ${meters} m`;
      if (label.textContent !== text) {
        label.textContent = text;
        track.setAttribute('aria-label', name);
        track.setAttribute('aria-valuenow', String(meters));
      }
      row.dataset.slot = player.slot;
      track.style.setProperty('--progress', `${player.distance / FIELD.target * 100}%`);
    });
  }

  showResult(state, players, localId) {
    const winner = state.winners.length === 1 && players.find(({ id }) => id === state.winners[0]);
    this.title.textContent = winner ? (winner.id === localId ? 'You win!' : `${winner.name} wins!`) : 'Draw';
    if (winner) {
      this.reason.textContent = state.reason === 'finish' ?
        `${winner.name} crossed the ${FIELD.target} m finish line first.` : `${winner.name} was the last runner alive.`;
    } else {
      this.reason.textContent = state.reason === 'finish' ?
        'Both runners crossed the finish line at the same time.' : 'Both runners were eliminated at the same time.';
    }
    this.distances.replaceChildren(...players.map((player) => {
      const row = document.createElement('div');
      row.dataset.slot = player.slot;
      const name = document.createElement('dt');
      name.textContent = playerLabel(player, localId);
      const meters = document.createElement('dd');
      meters.textContent = `${distance(player)} m`;
      row.append(name, meters);
      return row;
    }));
  }
}
