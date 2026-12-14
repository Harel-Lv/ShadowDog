import { validSkin } from '../skins.js';
import { FIELD } from './game.js';

const emptyInput = () => ({ jump: false, roll: false, dive: false, run: false, brake: false });
const normalizeInput = (input) => Object.fromEntries(Object.keys(emptyInput()).map((key) => [key, input?.[key] === true]));

export class RaceSession {
  constructor(sdk, game, now = () => performance.now()) {
    this.sdk = sdk;
    this.game = game;
    this.now = now;
    this.closed = false;
    this.transportLost = false;
    this.hostId = null;
    this.isHost = false;
    this.localId = '';
    this.roster = [];
    this.inputs = new Map();
    this.lastPeerInput = new Map();
    this.disconnectClock = null;
    this.inputSequences = new Map();
    this.sequence = 0;
    this.inputSequence = 0;
    this.lastSequence = -1;
    this.lastStateAt = now();
    this.receivedState = false;
    this.migrations = 0;
    this.migrationLatency = null;
    this.awaitingNewHost = false;
    this.accumulator = 0;
    this.sincePacket = 1000;
    this.sinceReliable = 1000;
    this.sinceReady = 1000;
    this.sinceInput = 1000;
    this.pendingReady = false;
    this.selectedSkin = null;
    this.roundReplays = new Map();
    this.sinceSkin = 0;
    this.stop = [];
    this.refreshContext();
    this.stop.push(sdk.onPacket((packet, sender) => this.receive(packet, sender)));
    this.stop.push(sdk.onEvent('RACE_STATE', (packet, sender) => this.acceptState(packet, sender)));
    this.stop.push(sdk.onEvent('RACE_READY', (data, sender) => this.handleReady(sender, data?.round, data?.skin)));
    this.stop.push(sdk.onEvent('RACE_SKIN', (data, sender) => {
      if (this.isHost && data?.round === this.game.state.round) this.game.selectSkin(sender, data.skin);
    }));
    this.stop.push(sdk.onEvent('RACE_REPLAY', (data, sender) => {
      if (sender !== this.hostId || !Number.isInteger(data?.round) ||
          data.round < this.game.state.round - 1 || data.round > this.game.state.round ||
          typeof data.playerId !== 'string' || !Array.isArray(data.replay) || data.replay.length > 5400) return;
      this.storeReplay(data.round, data.playerId, data.replay);
    }));
    this.stop.push(sdk.onLobbyUpdated(() => this.refreshContext()));
    this.stop.push(sdk.onPlayerJoined(() => this.refreshContext()));
    this.stop.push(sdk.onPlayerLeft(() => this.refreshContext()));
    this.stop.push(sdk.onDisconnected(() => { if (!this.closed) { this.transportLost = true; this.inputs.clear(); } }));
    this.stop.push(sdk.onReconnected(() => { this.transportLost = false; this.lastStateAt = this.now(); }));
  }

  refreshContext() {
    if (this.closed) return;
    const context = this.sdk.getContext();
    const nextHost = context.lobby?.hostId || context.localPlayer.id;
    const changed = this.hostId !== null && (nextHost !== this.hostId || context.isHost !== this.isHost);
    this.isHost = context.isHost;
    this.hostId = nextHost;
    this.localId = context.localPlayer.id;
    this.roster = (context.lobby?.players || context.players).slice(0, FIELD.maxPlayers);
    for (const player of this.roster) {
      if (!this.lastPeerInput.has(player.id)) this.lastPeerInput.set(player.id, this.now());
    }
    if (changed) {
      this.migrations++;
      this.migrationStartedAt = this.lastStateAt;
      this.awaitingNewHost = !this.isHost;
      this.migrationLatency = null;
      this.sequence = 0;
      this.lastSequence = -1;
      this.inputs.clear();
      this.inputSequences.clear();
      this.lastPeerInput.clear();
      for (const player of this.roster) this.lastPeerInput.set(player.id, this.now());
      this.disconnectClock = null;
      this.accumulator = 0;
      this.sinceReliable = 1000;
      if (this.isHost) {
        this.transportLost = false;
        this.migrationLatency = Math.max(0, Math.round(this.now() - this.lastStateAt));
      }
    }
    if (this.isHost) {
      this.updateConnections();
      this.game.setRoster(this.roster);
      this.updateConnections();
    }
  }

  selectSkin(skin) {
    if (!validSkin(skin) || this.pendingReady || !['waiting', 'finished'].includes(this.game.state.phase)) return;
    this.selectedSkin = skin;
    this.sinceSkin = 500;
  }

  handleReady(sender, round, skin) {
    if (this.closed || !this.isHost || !this.roster.some((player) => player.id === sender) || round !== this.game.state.round) return;
    if (this.game.state.phase === 'finished') this.game.newRound();
    this.updateConnections();
    this.game.setRoster(this.roster);
    this.updateConnections();
    this.game.selectSkin(sender, skin);
    this.game.ready(sender);
    const started = this.game.beginIfReady();
    this.sinceReliable = 1000;
    if (started) this.broadcast(true);
  }

  ready() {
    if (this.closed) return;
    this.pendingReady = true;
    this.sinceReady = 1000;
  }

  receive(packet, sender) {
    if (this.closed || !packet || packet.version !== 1) return;
    if (packet.type === 'STATE') { this.acceptState(packet, sender); return; }
    if (packet.type !== 'INPUT' || !this.isHost || packet.round !== this.game.state.round ||
        !this.roster.some((player) => player.id === sender) || sender === this.localId ||
        !Number.isSafeInteger(packet.sequence)) return;
    // Charge elapsed disconnection time before a late packet can restore a player.
    this.updateConnections();
    if (packet.sequence <= (this.inputSequences.get(sender) ?? -1)) return;
    this.lastPeerInput.set(sender, this.now());
    this.inputSequences.set(sender, packet.sequence);
    // Never use an id claimed inside an input packet to select another player's dog.
    this.inputs.set(sender, { value: normalizeInput(packet.input), at: this.now() });
  }

  acceptState(packet, sender) {
    if (this.closed || this.isHost || sender !== this.hostId || packet?.hostId !== this.hostId ||
        packet.version !== 1 || !Number.isSafeInteger(packet.sequence) || packet.sequence <= this.lastSequence ||
        packet.state?.round < this.game.state.round) return;
    if (!this.game.applySnapshot(packet.state)) return;
    this.lastSequence = packet.sequence;
    this.lastStateAt = this.now();
    this.receivedState = true;
    this.transportLost = false;
    if (this.awaitingNewHost) {
      this.awaitingNewHost = false;
      this.migrationLatency = Math.round(this.now() - this.migrationStartedAt);
    }
  }

  storeReplay(round, playerId, replay) {
    this.roundReplays.set(`${round}:${playerId}`, replay);
    for (const key of this.roundReplays.keys()) {
      if (Number(key.split(':')[0]) < round - 1) this.roundReplays.delete(key);
    }
  }

  broadcastReplay() {
    const state = this.game.state;
    if (state.phase !== 'finished') return;
    for (const player of state.players) {
      const replay = this.game.replays.get(player.id);
      if (!replay) continue;
      this.storeReplay(state.round, player.id, replay);
      this.sdk.sendEvent('RACE_REPLAY', {round: state.round, playerId: player.id, replay});
    }
  }

  broadcast(reliable = false) {
    if (this.closed || !this.isHost || this.transportLost) return;
    const packet = { version: 1, type: 'STATE', hostId: this.hostId, sequence: ++this.sequence, state: this.game.snapshot() };
    if (reliable) this.sdk.sendEvent('RACE_STATE', packet);
    else this.sdk.sendPacket(packet);
  }

  updateConnections() {
    if (!this.isHost || this.transportLost) return;
    const state = this.game.state;
    const now = this.now();
    const trackingDisconnect = this.disconnectClock?.round === state.round;
    if (trackingDisconnect) {
      this.game.advanceDisconnect(now - this.disconnectClock.at);
    }
    const rosterIds = new Set(this.roster.map((player) => player.id));
    for (const player of state.players) {
      const present = rosterIds.has(player.id);
      const receiving = player.id === this.localId || now - (this.lastPeerInput.get(player.id) ?? now) < 1500;
      const connected = present && receiving;
      if (player.connected && !connected) {
        this.inputs.delete(player.id);
        this.inputSequences.delete(player.id);
        if (present) {
          const lostAt = this.lastPeerInput.get(player.id) + 1500;
          player.connected = false;
          if (!trackingDisconnect) this.game.advanceDisconnect(Math.max(0, now - lostAt));
        }
      }
      player.connected = connected;
      if (!player.connected && state.phase === 'waiting') player.ready = false;
    }
    const disconnected = state.players.some((player) => !player.connected);
    if (disconnected) {
      this.disconnectClock = { round: state.round, at: now };
    } else {
      state.disconnectMs = 0;
      this.disconnectClock = null;
    }
  }

  frame(deltaMs, input) {
    if (this.closed) return;
    this.updateConnections();
    const dt = Math.max(0, Math.min(deltaMs, 250));
    this.sinceReady += dt;
    this.sinceInput += dt;
    this.sincePacket += dt;
    this.sinceReliable += dt;
    const local = this.game.state.players.find((player) => player.id === this.localId);
    this.sinceSkin += dt;
    if (!this.transportLost && local && !local.ready && this.game.state.phase === 'waiting' &&
        this.selectedSkin && local.skin !== this.selectedSkin && this.sinceSkin >= 500) {
      this.sinceSkin = 0;
      if (this.isHost) this.game.selectSkin(this.localId, this.selectedSkin);
      else this.sdk.sendEvent('RACE_SKIN', { round: this.game.state.round, skin: this.selectedSkin });
    }
    if (this.pendingReady && local?.ready && this.game.state.phase !== 'finished') this.pendingReady = false;
    if (this.pendingReady && !this.transportLost && this.sinceReady >= 350) {
      this.sinceReady = 0;
      if (this.isHost) this.handleReady(this.localId, this.game.state.round, this.selectedSkin);
      else this.sdk.sendEvent('RACE_READY', { round: this.game.state.round, skin: this.selectedSkin });
    }
    if (this.transportLost) return;
    const value = normalizeInput(input);
    if (!this.isHost) {
      if (this.sinceInput >= 1000 / 30) {
        this.sinceInput = 0;
        this.sdk.sendPacket({ version: 1, type: 'INPUT', round: this.game.state.round, sequence: ++this.inputSequence, input: value });
      }
      return;
    }
    const inputs = { [this.localId]: value };
    for (const [id, entry] of this.inputs) inputs[id] = this.now() - entry.at < 300 ? entry.value : emptyInput();
    this.accumulator += dt;
    const previousPhase = this.game.state.phase;
    while (this.accumulator >= 1000 / 60) {
      this.game.step(inputs);
      this.accumulator -= 1000 / 60;
    }
    if (this.sincePacket >= 1000 / 30) { this.sincePacket = 0; this.broadcast(); }
    if (previousPhase !== this.game.state.phase || this.sinceReliable >= 1000) {
      this.sinceReliable = 0;
      this.broadcast(true);
      this.broadcastReplay();
    }
  }

  get waitingForHost() {
    return !this.isHost && (!this.receivedState || this.now() - this.lastStateAt > 1500 || this.awaitingNewHost);
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    for (const stop of this.stop) stop();
    this.sdk.disconnect();
  }
}
