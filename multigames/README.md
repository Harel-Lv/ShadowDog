# ShadowDog on MultiGames — singleplayer pilot

This build keeps the existing runner gameplay and adds the official MultiGames SDK
**0.0.2**, loaded locally as an ES module. It is a singleplayer release, not a
multiplayer implementation. No multiplayer room or signaling connection is opened.

## Build and try it

From the repository root, with Node.js and pnpm installed:

```sh
pnpm install --frozen-lockfile
pnpm build:multigames
python3 -m http.server 4173 --directory dist/multigames
```

Open `http://localhost:4173/?name=Harel`. Serve over HTTP rather than opening the
HTML as a local file, because the game uses ES modules.

## Upload

Upload the **contents** of `dist/multigames/`: `index.html` and all its sibling files.
If the platform accepts ZIPs, zip those files directly, without a parent folder.
Use `thumbnail.png` if the publishing form asks for a thumbnail. The build enforces
the documented 2 MB HTML and 20 MB additional-asset limits and flattens all asset
paths. It does not publish automatically or submit to someone else's repository.

Official publishing requirements:
https://test-docs.multigames.io/versions/v0.0.2/index.html#requirements

## Platform behavior

- Initializes `SINGLEPLAYER` with one player and uses the SDK's local player name.
- Reacts to `onAudioMuteToggle`; platform mute overrides the game's sound button
  without changing the player's saved preference.
- Disables start on SDK initialization failure and shows a reload instruction.
- Closes the session on navigation. Restoring from the back-forward cache reloads
  the game to establish a fresh session.
- Does not show the standalone login/admin features or call the Express API.
- Saves personal bests per player name and difficulty **in this browser only**.
  No global leaderboard, cash prize, cross-device storage, or platform score API
  is claimed. If browser storage is blocked, play still works and scores remain
  available only for the current page session.
- Ads are not requested in this pilot.

The normal `client/game.html` still uses its original authentication and server
leaderboard. The MultiGames config is injected only into the generated build.

## Validation

```sh
pnpm test:multigames
pnpm exec playwright install chromium
pnpm test:multigames:ui
```

For a preinstalled Chromium, set `CHROMIUM_PATH=/absolute/path/to/chromium`.
The browser suite runs the real packaged SDK standalone and inside a test iframe
that responds using its platform handshake protocol. It checks gameplay completion,
local score persistence, platform identity/mute, blocked storage and mobile touch,
and visible SDK loading failures. This is a local shell test, not proof of acceptance
by the live MultiGames publishing service.

After uploading, verify the same flows in MultiGames itself, especially the player
identity, audio mute/unmute, touch controls and reopening the game.

## Next stage

The platform adapter is separate from the game. Multiplayer will require multiple
player entities, host-authoritative simulation, input/snapshot transport, round
lifecycle and host migration. Those features are intentionally deferred.
