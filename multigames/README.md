# ShadowDog on MultiGames — two-player race

The upload build uses the official **@multigames/sdk 0.0.2** as a local ES module.
Inside MultiGames, `index.html` opens the selected solo or multiplayer mode
using one SDK session. The first race starts automatically after both clients
exchange data and have five seconds to choose distinct runners. Both players
choose Play again for a rematch. The host rejects conflicting selections.

If direct acknowledgements stall for two seconds, the same pair exchanges
encrypted snapshots and inputs through /relay on the leaderboard worker.
Deploy migration 0001_relay.sql with the worker. HTTPS and access to the
worker origin are required for fallback. Keys are derived from the room and
player IDs, which do not provide independent player authentication. The worker
keeps the latest frame per side, ignores frames older than four seconds and
opportunistically removes records older than 30 seconds on subsequent requests.
Fallback latency depends on the round trip to the worker.

## Build and upload

```sh
pnpm install --frozen-lockfile
pnpm build:multigames
python3 -m http.server 4173 --directory dist/multigames
```

Open `http://localhost:4173/`. Share the six-digit room code, or open the same
`?room=123456` in two browsers. `?name=Harel` sets a standalone display name;
inside MultiGames, the SDK receives the platform player identity and room.
In standalone mode both players press **Ready to race**. A rematch also requires both players.
The SDK uses MultiGames signaling for standalone multiplayer as documented;
an internet connection to that service is required.

Upload the **contents** of `dist/multigames/`, or ZIP its files without an enclosing
folder if the publishing UI accepts ZIPs. All files are at the top level; the build
checks the 2 MB entry-point and 20 MB asset limits. A thumbnail is included.
No development server, test fixture, database or private credentials are shipped.

Official guide: https://test-docs.multigames.io/versions/v0.0.2/index.html

## Game rules, global ranking and controls

- Multiplayer uses a 90-second Hard competition on two independent 500 × 500 views.
- Each full second of forward motion earns 10 points. Each defeated enemy earns 25 points.
  Distance and the finish line are removed from multiplayer. The singleplayer mode retains its existing rules.
- A fallen player keeps their points while the opponent continues. The round ends at 90 seconds
  or when both players fall. Highest score wins, and equal scores draw. First to 2 round wins takes
  the series. A new series resets the scores.
- The host owns physics and collisions. Input expiry pauses for reconnect, with a 10-second
  wall-clock grace period, including packet loss while the room roster stays unchanged.
- Arrow keys move, jump and sit/dive. Space also jumps and Enter rolls. Mobile has touch controls.
- The shared leaderboard offers all-time and weekly personal bests. Week boundaries use UTC.
  It uses the separate public leaderboard Worker at
  https://shadowdog-global-scores.nearbyknot5.chatgpt.site.
- Each browser stores a server-issued player credential under its SDK player ID. Profiles do not
  automatically merge across devices or after storage is cleared. The SDK does not supply a
  server-verifiable account assertion, so displayed names are guest names.
- The server issues short-lived run tickets and recomputes scores from completed input replays
  with the shared versioned rules and fixed seed. Duplicate submissions are idempotent.
  Incomplete, accelerated or invalid replays are rejected. This validates simulation outcomes,
  and does not establish that inputs were produced by a human or by a verified platform account.
- Historical input is unavailable after host migration. Such a round is playable but unranked.
  A surviving player's partial run after an opponent disconnects is also unranked.
- The leaderboard schema is in leaderboard/drizzle. Build its Worker with
  `pnpm build:leaderboard`. Game assets use `pnpm build:multigames`.
  The main game preview stays private. The separate API is public so platform players can use it.
- Wins are room-local. Global scores persist in the leaderboard database. Standalone solo scores
  remain browser-local and are separate from this standardized ranked competition.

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
