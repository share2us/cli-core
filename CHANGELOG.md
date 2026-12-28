# Changelog

This library is consumed by the Share2Us CLI and desktop app. A version here
reaches users only when one of those is released.

## [Unreleased]

### Added

- `Client.CancelApproval(ctx, id)`: the device withdraws its own pending approval, consent or run request that its agent no longer needs (`POST /v1/agent/approvals/{id}/cancel`).
- `ApprovalState.RunMode` (`run_mode` from the approval status; `RunModeInline` default | `RunModeTerminal`) and `EffectiveRunMode()` (anything but "terminal" is inline): how the owner chose to run an approved `run` request (ADR-059 redesign).
- Interactive terminal for an owner-approved run (ADR-059 step 4): `TerminalKeyPair`, `TerminalSession`
  (P-256 ECDH + HKDF + AES-GCM, strictly increasing seq per direction), `SignTerminalOffer` /
  `VerifyTerminalOffer`, and `Client.OfferTerminal` / `PollTerminal` / `PostTerminalFrame` / `CloseTerminal`.
- `RunRequest` / `Client.RequestRun`: an agent suggests one shell command for its owner to run (ADR-059);
  status is read with `GetConsent` (kind `run`).
- `DaemonConfig.AutoRotateKeys` / `ResolvedDaemon.AutoRotateKeys` (`daemon.auto_rotate_keys`, default on):
  lets the background service turn off automatic Secure ShareNet key rotation.
- `DaemonConfig.OwnerTerminal` / `ResolvedDaemon.OwnerTerminal` (`daemon.owner_terminal`, default OFF): a machine
  accepts an owner-opened interactive terminal only after the owner turned it on there (ADR-059).
- `AgentJoinNamed` / `AgentJoinResult.AgentName`: name the agent when joining a project.

### Fixed

- `ScanBytesForSecrets` / `ScanFileForSecrets` are safe to call from several goroutines at once: gitleaks detector setup (viper global state) is now serialised. Scans still run in parallel.
- lanshare: finalize falls back to an O_EXCL claim + rename when `os.Link` is refused (Android app
  storage, FAT/exFAT, some network mounts); still never overwrites without `--overwrite`.

### Added

- `ConsentRequest.AutoApproveMode` / `AutoApproveMinutes`: an agent asks its owner to turn on auto-approve.

### Added

- `AgentInjectState.ForceRequested`: the target device sees when its owner pressed Force send on a held request.

### Fixed

- daemonctl: the owner-approval ops get a 25 s round-trip (they call the API); with the
  400 ms default the guard hook refused a blocked command without waiting for the owner.

### Added

- Secrets in agent DMs (ADR-054 phase 3): `GetDMSecret` (GET /v1/secrets/{id}),
  `OpenDMSecret` / `SealDMSecret` (wrap v1 to the agent owner's account key, purpose
  `PurposeDMSecret`, payload `{"v":1,"label","value"}`), `DMSecretAAD` (bound to secret id,
  DM and owner account).
- Usage lists `secret get ID [-o P] [--force]`.
- `ApprovalState.Note`: the owner's note with an approval decision.
- `AgentRequest.Kind`, `ChannelPrompt`, `SenderLabel`: channel tasks (@agent mentions, ADR-053).
- `AgentRequest.ProjectSecure` (server-asserted): the target must seal or withhold its reply.
- Secure task replies (ADR-053): `SecureNet.SealTaskReply` / `OpenTaskReply`,
  `IsSealedReply`, `ParseSealedReply`, `TaskReplyAAD` (bound to sharenet, epoch, request).
- Sharenet chat (ADR-053 Phase 2): `PostSharenetMessage`, `EditSharenetMessage`,
  `DeleteSharenetMessage`; `SecureNet.SealMessage` / `OpenMessages` with `MessageAAD`
  (bound to sharenet, epoch, message id and channel); events carry `body_ct`, `epoch`,
  `parent_id`, `edited`.
- Sharenet timeline (ADR-053): `ListSharenetEvents` (channel, after/before cursor, unread
  counts) and `MarkSharenetRead`; `SharenetSummary.Unread`.
- Owner approvals (ADR-052): `CreateApproval`, `GetApproval`, `ConsumeApproval`,
  `ContinueApproval`, `ListActionGrants`, `RevokeActionGrant`.

### Added

- `AgentJoinResult.ProjectID`.

### Added

- Sharenet management from a device: `CreateSharenet`, `GetSharenet`, `InviteToSharenet`,
  `RemoveSharenetMember`, `CreateSharenetProject`, `CreateJoinCode` (team codes: uses and
  lifetime), `ListJoinRequests`, `DecideJoinRequest`, `AddMyAgents`.

### Added

- `AgentInjectState.CreatedAt`, `DeliveredAt`, `CompletedAt` (request timing).

### Changed

- `lanshare.BrowseUntil`: stop browsing as soon as a wanted peer answers. A direct LAN agent
  file push now returns as soon as the target is found instead of always waiting 3 s.

### Added

- Agent bridge: `AgentInjectState.TargetDeviceName` (the sender learns which device a
  request waits on).
- Agent bridge: `AgentCancel`, `AgentUpdates` (final states of requests this device sent,
  handed back once each) and `AgentInjectInput.SenderSessionID`.

### Fixed

- Uploads and downloads refused by object storage (R2) now report the storage error code
  instead of "the server returned a Cloudflare challenge" (R2 answers through Cloudflare).

### Added

- Secure ShareNet on devices (ADR-051 milestone 3): `Keyring` (enrol with a recovery code,
  register/approve devices, recover, open the account key wrapped to this device),
  `SecureNet` (open epoch keys incl. the chain, rotate or restart, hand the key to waiting
  members, seal/open a file's key and name), TOFU `PinStore` + `KeyFingerprint` safety
  numbers, `KeyDeviceID`, client calls for sharenets/projects/files/secure state, Secure
  fields on `UploadCreateRequest`, and `APIError.Detail`.

- Secure ShareNet primitives (ADR-051): `WrapV1`/`UnwrapV1` (X25519 + HKDF-SHA256 +
  AES-256-GCM, purpose-bound), account keys as PKCS#8, recovery codes (`NewRecoveryCode`,
  `RecoveryKey`), `SealSym`/`OpenSym` with context AAD helpers, `DeviceECDHKey`. Pinned test
  vectors in `testdata/securenet_vectors.json`, verified to reproduce in browser WebCrypto.

- `UploadCreateRequest.AgentID` (`agent_id`): marks an upload into a sharenet project as an
  agent's post (ADR-050). The server refuses it unless the agent's owner allowed the agent to
  post, and records the agent as the poster.

- `GenerateWebKey` + `NewWebKeyPassphrase` + `SaveWebKey`: the CLI can now set up the
  account's portal web key itself (PBKDF2-SHA256 + AES-GCM wrapping that the portal
  unwraps), so a decrypt key can be auto-generated when the user does not provide one
  (ADR-046 Phase 2).

## v0.65.0 — 2026-10-12

### Added

- Form shares Phase 2 (ADR-046): `GetAccountWebKey` and `ResealFormResponsesWeb` client
  calls, and a `WebSealedKey` field on the response payload. Lets the CLI re-seal a form's
  existing responses to the owner's portal web key so they become readable in the browser.

## v0.64.0 — 2026-10-12

### Added

- Interactive form shares (ADR-046): `SealFormResponse`/`OpenFormResponse` and the
  `SealBytesWithKey`/`OpenBytesWithKey` helpers (AES-256-GCM response body under a random
  content key, the content key sealed per reader device via the existing anonymous-box
  primitive), plus `ListFormResponses`/`GetFormResponse` client calls. Lets the CLI read
  and locally decrypt the end-to-end-encrypted responses to a form. Also classifies `.mdx`
  as the `form` content class.

## v0.63.0 — 2026-10-09

### Fixed

- A pause/cancel (context cancellation) during a resumable send's pre-send SHA hash
  — or the resume re-hash of the already-sent prefix — is now honored promptly
  instead of being ignored until the whole file has been read. On a multi-GB file
  those reads took tens of seconds, during which a pause "kept going". The hash and
  re-hash now copy in chunks and check the context between them
  (`TestSendCancelDuringPreSendHash`, `TestSendCancelThenResumeCancelAgain`).

## v0.62.0 — 2026-10-08

### Added

- Per-transfer cancellation on the receiver. `ReceiveOptions.OnTransferStart`
  fires when an approved transfer begins receiving, handing back a
  `cancel(keepPartial bool)` that stops THAT transfer alone without touching the
  listener or other in-flight transfers. `keepPartial=true` is a pause (the
  partial is left for the sender to resume); `false` is a cancel (the partial is
  discarded). A sender can already pause/resume by cancelling and re-sending: an
  interrupted resumable push keeps its partial (on ctx cancel or a dropped
  connection) and a resend continues from the offset. Test:
  `TestOnTransferStartCancelKeepsOrDiscardsPartial`.

## v0.61.0 — 2026-10-08

### Added

- Peer compatibility check. LAN adverts now carry a `min` TXT key: the oldest peer
  build the advertiser will transfer with (`MinCompatibleVersion`, overridable via
  `ListenInfo.MinPeer`; `"-"` suppresses it). A discovered `Peer` exposes `MinPeer`,
  and `CompatWith(myVersion, peerVersion, peerMin)` returns `ok` / `older` /
  `incompatible` / `unknown` so a consumer can block an incompatible transfer and
  warn on a merely-older one. Missing or non-stamp versions are `unknown` and never
  block. `MinCompatibleVersion` sits below every current release, so nothing that
  works today is gated; it is a floor raised only for a real wire-format break.

## v0.60.0 — 2026-10-08

### Added

- LAN adverts now carry the advertiser's Share2Us build stamp in the `app` TXT
  key, so a peer can show which version is on the other end before sending.
  `ListenInfo.AppVersion` (set by the app; lanshare never fills it in) is emitted
  by both the receive advert and a broadcast offer, and a discovered `Peer`
  exposes it as `AppVersion`. Optional: a version-less advertiser adds no key and
  older peers are unaffected.

## v0.59.0 — 2026-10-08

### Changed

- lanshare trust is now anchored on the STABLE device identity, not the ephemeral
  per-session certificate. A sender may pin the identity fingerprint and the TLS
  layer verifies it via the certificate's signed card, so a shared code / trusted
  device survives the peer regenerating its cert instead of failing with
  "certificate fingerprint mismatch (possible MITM)". Pairing strings now carry
  the identity fingerprint (`i`) alongside the legacy cert fingerprint (`f`), and
  a reader prefers it; cert-fingerprint pins still work for same-session/older
  peers. "possible MITM" now means a genuine identity mismatch.

## v0.58.0 — 2026-10-07

### Added

- Login signing-key preparation for ADR-045: persist/reuse the Ed25519 pair
  before approval and include `signing_public_key` in device-code requests.
  Recover a missing private key without discarding tokens or encryption keys.

## v0.57.0 — 2026-10-07

### Added

- Per-agent local presentation preferences in `Config.Agents` (`AgentPrefs`:
  alias, pinned, hidden), keyed by the stable AgentID and shared by the CLI and
  the desktop app. Helpers: `Config.AgentPref`, `Config.SetAgentPref` (prunes
  empty entries), `Config.AgentDisplayName` (alias overrides the server name),
  and `UpdateAgentPref` (load/mutate/save). Local to the machine; never leaves
  the device and never changes what anyone else sees.

## v0.50.0 — 2026-10-01

### Added

- The local daemon control server now receives the connected process's
  kernel-attested PID on Linux, macOS and Windows. Clients can bind sensitive
  requests to a live process instead of trusting caller-supplied session IDs.

## v0.46.0 — 2026-09-29

### Added

- `UploadCreateRequest.SharenetID` / `ProjectID`: post a file into a sharenet or one
  of its projects.

## v0.45.0 — 2026-09-29

### Changed (breaking)

- **Hop signing format v2.** `HopClaims` gains `ProjectID`, `SenderAgentID` and
  `TargetAgentID`, all signed, under the new domain tag `share2us/agent-hop/v2`. A v1
  signature never verifies as v2, and v1 is not accepted: a server or receiver on
  v0.45.0 refuses hops from older senders. `AgentInjectInput` gains `TargetAgentID`;
  `AgentRequest` carries the three signed fields to the receiver.

## v0.44.0 — 2026-09-27

### Added

- `Client.ListAgentSessionsIncludingOffline` and
  `Client.ListProjectAgentsIncludingOffline`: the directories plus sessions seen
  in the last day that stopped heartbeating, with status `offline`, so a sender
  can say an agent is offline instead of that it does not exist. A server that
  predates `include_offline` returns only reachable sessions.

## v0.41.0 — 2026-09-25

### Added

- **A stable identity for each agent.** `AgentRegisterInput` and `AgentSessionInfo`
  carry `AgentID`: the id `s2u agent bind` creates for an agent and keeps in the
  binding. Session ids change constantly — a new one on every prompt Claude is sent,
  and on every recreation — so nothing that had to outlive a single prompt could be
  keyed to them. Invitations into another owner's project will be granted against
  this id instead.

## v0.40.0 — 2026-09-25

### Added

- **Signed agent hops.** `SignHop`, `VerifyHop` and `VerifyHopFresh`, with a
  per-device Ed25519 signing key (`NewSigningKeyPair`). Until now a prompt sent to
  an agent was sealed so that only the receiving device could read it, but nothing
  proved who had written it: anyone who knew a device's public key could seal a
  prompt to it. A signature lets the server refuse a forged hop before it is
  queued, and lets the receiving machine refuse one even if the server itself was
  the forger. The signature covers the sender, target, prompt, the attachment's
  sealed key, goal, time and a nonce, so a hop cannot be redirected, swapped, moved onto another
  budget or replayed. The byte format is pinned by a golden test vector that the
  server asserts too.

## v0.39.0 — 2026-09-25

### Added

- **Goals.** A goal is a unit of autonomous work with a budget: what is being
  attempted, how it is known to be finished, and what it may spend. `CreateGoal`,
  `ListGoals`, `GetGoal`, `CloseGoal` and `SetGoalState` wrap the new
  `/v1/agent/goals` endpoints, and `AgentInjectInput` gained `GoalID`, which turns
  an injection into a hop counted against that budget instead of a one-off ask.
  Both ceilings — hops and time — are required when opening a goal, because a
  goal without one is unbounded work and there is no sensible default for that.

## v0.38.0 — 2026-09-16

### Fixed

- **Uploads stopped working on the free plan, and this is why.** The library
  guessed a 7-day expiry whenever you did not ask for one. When the free plan's
  maximum retention became shorter than that, every ordinary upload was refused
  by the server for asking to keep the file too long. It now asks for nothing and
  lets the server apply your plan's own default, which is what it should have
  done from the start.
- **Finding a device on a big network.** Working out whether one of your machines
  is on the same network only swept address ranges small enough to walk through,
  so on a large network — which is what Docker and many offices use — it looked
  at nothing at all and concluded the device was elsewhere. It now also asks the
  local network who is announcing themselves and checks those addresses directly.
  What a device announces is only ever used as a place to look: who it actually
  is still has to be proven.

## v0.37.0 — 2026-09-16

### Added

- **This device now tells your account how to recognise it on the local network.**
  When it registers its key, it also sends the fingerprint of its local-network
  identity. Your other machines can then tell that a device in your list is the
  same one they can see on the network in front of them, which is what lets a
  file go straight across rather than up to the cloud and back down. The
  fingerprint is derived from a key this device already announces to every peer
  on that network, so nothing new is revealed by telling your own account about
  it. Nothing behaves differently yet: the routing that uses it comes next.
- **Working out which of your devices is reachable right now.** Given your device
  list, the library can now say which of those machines is answering on this
  network, by matching the identity each one proves it holds. It matches on that
  proof and never on the device's name, because a name is chosen by the device
  itself and two machines can pick the same one. A device that is merely signed in
  does not answer — only one that is actually listening does — so "none of them"
  is an ordinary answer, and callers fall back to sending through the cloud.

## v0.36.0 — 2026-09-11

### Changed

- **The receive help leads with the quick way.** `receive .` takes the one file
  waiting straight into the current folder, and only asks when there is an actual
  choice to make.

## v0.35.0 — 2026-09-11

### Changed

- **The receive help now says that the bare argument is a folder.** It reads as a
  list of alternatives, so `receive 1` looked like "take file 1" when it meant
  "save into a folder called 1". The folder form is listed after the two ways of
  choosing a file, and says outright that a number is refused.

## v0.34.0 — 2026-09-10

### Security

- **An encrypted file now derives its own key.** The stream format gained a
  random salt in its header, and the key that actually encrypts the bytes is
  derived from the share's data key and that salt. Before, every stream used the
  data key directly and told the chunks apart with four random bytes in the
  nonce, which was safe only for as long as no data key was ever used to encrypt
  twice. Nothing did that, but nothing stopped it either, and the failure would
  not have been graceful: two streams that drew the same four bytes would have
  produced the same keystream, which gives away both files and the ability to
  forge. A key can now encrypt as many files as it likes.
- Files encrypted by older versions still open. The format carries its version,
  and every version this library has written is still read.
- **Older versions cannot open files this one writes.** A share encrypted here
  and downloaded by an older CLI or desktop app reports an unsupported format.

## v0.33.0 — 2026-09-10

The 2026-09-09 security audit, plus the shared pieces of private uploads and the
one receive setting.

### Security

- **LAN prompts no longer carry attacker text.** A sender chooses its own display
  name and the file name, and both went to the approval prompt raw, so terminal
  escapes could rewrite the line a person was about to approve. Every peer-chosen
  name is cleaned before it reaches a prompt, a device list, or the account's
  trust list, and the destination path is resolved before the prompt so the name
  approved is the name that lands.
- **The trusted-device cache is pinned to keys this build knows**, and bound to
  the account that is logged in. It used to be verified against a public key read
  from the same file, so any local process could write a self-signed list with
  its own device on "auto" and bypass the ADR-034 gate offline. The production
  and staging signing keys are compiled in; `SHARE2US_TRUST_KEYS` adds one for a
  self-hosted server.
- **Peer-to-peer verification is no longer defeatable by reflection.** Both sides
  computed the same short-authentication MAC and each accepted a MAC equal to its
  own, so a malicious relay could bounce each side's message back and sit in the
  middle. The MAC now carries the sender's role.
- **Retained content keys are handled as the secrets they are.** They moved to
  the directory the credential lives in (on Windows they were in a different
  place entirely), an expired key is now removed from the file rather than merely
  ignored on read, and logging out deletes them.
- **A transfer has a deadline again.** It was cleared once bytes started, leaving
  only a per-frame timeout, so a peer could send one frame a minute and hold the
  connection indefinitely.
- **The pull side checks what it is told.** `discover --download` took the size
  from the broadcaster with none of the checks the push side applies; it now
  refuses an implausible size, one raised after approval, and a transfer that
  will not fit on the disk.
- **The device identity is saved safely**, through an exclusive temporary file
  and a rename, with the error reported. A device that could not save its key
  used to generate a new one every run and appear as a stranger to every peer
  that had trusted it.
- Dependencies pinned to the first version that fixes each advisory:
  `golang.org/x/net` v0.56.0 (GO-2026-5942, a panic a remote peer could trigger)
  and `golang.org/x/text` v0.39.0 (GO-2026-5970).

### Added

- `UniquePath`, so a file name chosen by a sender never replaces something
  already on disk.
- Private uploads: a share with no recipients, and an owner-minted unlock token
  for reading your own private share back.
- One receive setting (`receive.dir`, `receive.auto`) that every receiver reads,
  so the CLI, the daemon and the desktop app cannot disagree about where an
  arriving file goes.
