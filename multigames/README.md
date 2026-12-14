# ShadowDog on MultiGames — two-player race

The upload build uses the official **@multigames/sdk 0.0.2** as a local ES module.
`index.html` is a two-player race. `solo.html` retains the existing singleplayer
pilot and its browser-local high scores. The original standalone client/server
remain available separately.

## Build and upload

```sh
pnpm install --frozen-lockfile
pnpm build:multigames
python3 -m http.server 4173 --directory dist/multigames
```

Open `http://localhost:4173/`. Share the six-digit room code, or open the same
`?room=123456` in two browsers. `?name=Harel` sets a standalone display name;
inside MultiGames, the SDK receives the platform player identity and room.
Both players press **Ready to race**. A rematch also requires both players.
The SDK uses MultiGames signaling for standalone multiplayer as documented;
an internet connection to that service is required.

Upload the **contents** of `dist/multigames/`, or ZIP its files without an enclosing
folder if the publishing UI accepts ZIPs. All files are at the top level; the build
checks the 2 MB entry-point and 20 MB asset limits. A thumbnail is included.
No development server, test fixture, database or private credentials are shipped.

Official guide: https://test-docs.multigames.io/versions/v0.0.2/index.html

## Game rules and controls

- Each player has the singleplayer 500 × 500 game view and the Hard difficulty
  rules. The black and silver dogs have separate lives, stamina, score and
  progress. Both courses use the same initial random seed. On wide screens the
  local player is on the left and the opponent is on the right. On narrow
  screens the opponent preview can be expanded below the local game.
- Left and Right start running and move the dog. Up or Space jumps. Enter rolls.
  Down sits on the ground and dives from the air. Touch buttons provide the same
  controls.
- The first runner to 250 m wins, or the last dog alive wins. A simultaneous
  finish or simultaneous elimination is a draw. The race progress shows both
  runners and the lead in meters. The result shows the reason and final distances
  while players get ready for a rematch.
- The host owns physics, collision detection, scoring and round transitions.
  Peers send input, receive snapshots and interpolate their display.
- A player leaving during countdown cancels that start. During a race, disconnected
  runners stop and retain their position and health; the remaining runner continues.
- Rejoining with the same SDK player id restores the runner's state. A different
  player joining mid-race waits until the next round. Disconnection does not heal
  damage or reset progress.
- If the SDK promotes a peer, it continues from its latest accepted snapshot,
  including enemy positions, random generator state, timers, health, stamina and win counts.
  Host identity and sequence checks reject stale snapshots and forged peer state.
  Input expires after 300 ms without an update. A rematch preserves win counts.
- The I key exposes role, host, state age, sequence, round and migration diagnostics.
- Platform audio mute overrides the player's sound setting. The standalone server
  login, cash-prize notice and global leaderboard are not part of this race build.
  Multiplayer wins last for the current room session; no persistent platform score
  service is assumed. No ads are requested.

## Validation

```sh
pnpm test:multigames
pnpm exec playwright install chromium
pnpm test:multigames:ui
```

Set `CHROMIUM_PATH` to use a preinstalled Chromium. Browser tests include a real SDK
platform/signaling handshake and singleplayer/audio regressions. The two-browser
race test uses a clearly isolated **test-only SDK-compatible transport** when the
executor cannot gather ICE candidates. It tests independent controls, state sync,
host changes and rejoin; that transport is never included in the upload bundle.

The actual SDK/WebRTC end-to-end test is opt-in:

```sh
MULTIGAMES_REAL_WEBRTC=1 pnpm test:multigames:ui --grep 'webrtc transport'
```

Run it on a machine with working WebRTC/network interfaces. See
[NETWORK-FINDINGS.md](./NETWORK-FINDINGS.md) for exactly what was verified and what
still needs a live test. A passing simulated transport test is not evidence of
live WebRTC connectivity or MultiGames publishing acceptance.

Before publishing, test the upload on MultiGames with two real browsers/devices:
room identity, readiness, jump/roll, winner/rematch, audio mute, host departure,
peer reconnection and mobile controls. Test across separate networks as well;
NAT/firewall connectivity and host selection are provided by the SDK/platform.
