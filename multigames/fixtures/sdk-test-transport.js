// TEST ONLY. Browser integration tests substitute this for the SDK module.
// It exercises gameplay with two isolated browsers when the executor cannot
// enumerate interfaces or gather WebRTC ICE candidates. Never included in dist.
export function createMultiGamesSDK() {
  const handlers = new Map();
  const events = new Map();
  let socket;
  let context;
  const emit = (name, ...args) => handlers.get(name)?.forEach((fn) => fn(...args));
  const subscribe = (name, fn) => {
    if (!handlers.has(name)) handlers.set(name, new Set());
    handlers.get(name).add(fn);
    return () => handlers.get(name).delete(fn);
  };
  return {
    init(options) {
      return new Promise((resolve) => {
        const params = new URL(location.href).searchParams;
        const roomCode = params.get('room');
        const player = { id: params.get('id'), name: params.get('name'), isGuest: true };
        socket = new WebSocket('ws://127.0.0.1:4173/test-transport');
        socket.onopen = () => socket.send(JSON.stringify({ type: 'ATTACH', roomCode, player }));
        socket.onmessage = (event) => {
          const message = JSON.parse(event.data);
          if (message.type === 'CONTEXT') {
            const previous = context;
            const players = message.players;
            context = { mode: 'MULTIPLAYER', roomCode, localPlayer: players.find((entry) => entry.id === player.id), players, isHost: message.hostId === player.id, lobby: { hostId: message.hostId, players } };
            if (!previous) resolve(context);
            else {
              for (const entry of previous.players) if (!players.some((item) => item.id === entry.id)) emit('left', { playerId: entry.id });
              for (const entry of players) if (!previous.players.some((item) => item.id === entry.id)) emit('joined', entry);
              emit('lobby', context.lobby);
            }
          } else if (message.kind === 'PACKET') emit('packet', message.data, message.sender);
          else if (message.kind === 'EVENT') events.get(message.name)?.forEach((fn) => fn(message.data, message.sender));
        };
        socket.onclose = () => emit('disconnected');
      });
    },
    getContext: () => context,
    sendPacket: (data) => { if (socket.readyState === 1) socket.send(JSON.stringify({ kind: 'PACKET', data })); },
    sendEvent(name, data, target) {
      if (!target || target === context.localPlayer.id) events.get(name)?.forEach((fn) => fn(data, context.localPlayer.id));
      if (socket.readyState === 1) socket.send(JSON.stringify({ kind: 'EVENT', name, data, target }));
    },
    onEvent(name, fn) {
      if (!events.has(name)) events.set(name, new Set());
      events.get(name).add(fn); return () => events.get(name).delete(fn);
    },
    onPacket: (fn) => subscribe('packet', fn),
    onLobbyUpdated: (fn) => subscribe('lobby', fn),
    onPlayerJoined: (fn) => subscribe('joined', fn),
    onPlayerLeft: (fn) => subscribe('left', fn),
    onDisconnected: (fn) => subscribe('disconnected', fn),
    onReconnected: (fn) => subscribe('reconnected', fn),
    onAudioMuteToggle: (fn) => subscribe('mute', fn),
    disconnect() { socket?.close(); },
  };
}
