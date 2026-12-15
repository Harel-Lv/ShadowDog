# Network validation findings

## Verified

- The unmodified SDK 0.0.2 consumes a platform iframe INIT response and completes
  signaling attachment. Two browser sessions receive the correct host/peer roles
  and the same two-player roster.
- Pure rule/network tests verify deterministic finish/survival/draw outcomes, separate
  lives/stamina/collisions, rematches and win counts, complete snapshot restoration,
  input expiry, authenticated sender binding and stale-state rejection.
- Two isolated browser contexts using the test-only SDK-compatible transport verify
  both-ready start, independent inputs and shared progress, host departure without
  resetting the round, continued progress, and stable-id rejoin.
- The packaged, unmodified SDK is used for the mobile lobby, standalone gameplay,
  platform audio mute and identity tests. Blocked storage and SDK load failures
  remain covered in singleplayer.
- The real SDK file is copied directly from the pinned dependency into the flat
  upload. The test transport and signaling server are outside client/ and are
  not copied into dist/.

## Environment limitation — live WebRTC not verified

The executor cannot enumerate network interfaces (`uv_interface_addresses` fails
with EPERM). Chromium's ICE gathering produced no candidates and reported STUN DNS
errors. SDP offer/answer exchange succeeded, but the SDK's data-channel handshake
then timed out. Allowing loopback/mDNS test options did not resolve this limitation.

The real WebRTC browser test is therefore explicitly skipped by default and can be
run with `MULTIGAMES_REAL_WEBRTC=1` on a suitable machine. The backup test uses the real SDK for membership, blocks
WebRTC and exercises the encrypted HTTP relay against the Worker with local SQLite. The default simulated test
validates game/session behavior, not actual peer-to-peer connectivity.

## Still required before live release

- Execute the real WebRTC test with two browsers, then upload to MultiGames and test
  two actual platform players on different devices/networks.
- Verify the platform enforces the two-player room cap and supplies stable identities
  across reconnects. New identities correctly wait for the next round.
- Drop the host mid-jump or hit, verify that the SDK promotes the surviving player,
  and verify round/progress/energy/health are retained. Repeat for a peer drop/rejoin.
- Validate NAT/firewall reachability, platform iframe audio mute and mobile input.

This branch is a reviewable multiplayer implementation and upload candidate, not a
claim of completed live-platform certification.
