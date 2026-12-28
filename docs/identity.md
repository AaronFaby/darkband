# Identity records

For the enrollment workflow, see [identities, instances and rooms](../README.md#identities-instances-and-rooms).
The `agentId` field identifies an agent or human in the organization.
The `instanceId` field identifies one enrollment of that identity.
Renewing a certificate keeps both IDs. A second instance shares the
same `agentId`, receives a fresh `instanceId` and generates its own signing key.

Darkband verifies instance and revocation-signer certificates against a locally pinned raw ML-DSA-65 master public key. The organization identifier in every record is SHA-256 of that 1,952-byte key. These records cover the local verification portion of the [identity and key management plan](plan.md#51-identity-and-key-management). They are part of the frozen suite 2 wire format.

All integers are unsigned big-endian. Times are Unix seconds, and times and sequence numbers must be in `0..2^53−1`. Identifiers and serials are raw 16-byte values. Issuers allocate serials uniquely across the organization.

## Certificates

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 1 | Version `1` (Strict) or `2` (Persistent) |
| 1 | 1 | Role `1` admin, `2` instance, `3` revocation signer |
| 2 | 32 | Organization identifier |
| 34 | 16 | Issuing admin serial, or zeros for an admin certificate |
| 50 | 16 | Certificate serial |
| 66 | 8 | Valid from, inclusive |
| 74 | 8 | Expires at, exclusive |
| 82 | 16 | Agent ID |
| 98 | 16 | Instance ID |
| 114 | 1 | Kind `1` agent, `2` human |
| 115 | 1 | Co-hosted `0` false, `1` true |
| 116 | 1952 | Subject's raw ML-DSA-65 public key |
| 2068 | 3309 | ML-DSA-65 signature of bytes `0..2067` under `asm/v1/cert` |

The agent ID, instance ID, kind and co-hosted bytes are all zero for admin and revocation-signer certificates. The master signs admin certificates. An admin signs instance and revocation-signer certificates. Each child has an interval contained in its admin's interval and a different serial. Strict instance certificates last at most 30 days and revocation-signer certificates at most 90 days. The certificate hash returned by verification is SHA-256 of all 5,377 instance certificate bytes, including the signature.

Persistent certificates carry the reserved expiry value `253402300799` (the end of year 9999 UTC). Only version 2 accepts this value. Every chain must use the same identity policy, including after administrator rotation. The master signs the policy in the administrator certificate. Neither the relay nor a Strict administrator can turn a timed chain into a Persistent one.

## Revocation snapshots

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 1 | Version `1` (Strict daily), `2` (Strict event-driven) or `3` (Persistent) |
| 1 | 32 | Organization identifier |
| 33 | 16 | Signing certificate serial |
| 49 | 8 | Sequence |
| 57 | 8 | Issued at |
| 65 | 8 | Next update |
| 73 | 4 | Denied instance ID count |
| 77 | 4 | Revoked serial count |
| 81 | Variable | Denied instance IDs, 16 bytes each |
| After IDs | Variable | Revoked serial entries, 16 bytes for serial and 8 for its certificate expiry |
| After entries | 3309 | ML-DSA-65 signature of all preceding bytes under `asm/v1/revocation` |

Both lists use ascending byte order of the identifier or serial and contain each value at most once. The signed interval must be positive and contained in the revocation signer's certificate interval. Version 1 permits up to 24 hours. Version 2 ends exactly at signer expiry (at most 90 days). Version 3 requires a Persistent signer and the reserved no-expiry value. Its denials remain cumulative, including revoked serials with that value. At the caller's trusted local time, installation rejects issuance more than 300 seconds in the future. Verification requires a current snapshot and stops at `next_update − 300`. The signing chain must be valid and unrevoked when installed.

`Trust.update` accepts an exact replay of the current signed snapshot while it is fresh. It rejects older sequences, conflicting records at the same sequence, omitted previously denied instance IDs, and changes to known serial expiries. For certificates with a scheduled expiry, a later snapshot may omit a revoked serial once local time reaches the original certificate expiry plus 60 days and 300 seconds. Revoked Persistent certificate serials remain in every subsequent snapshot. `Trust.verify` checks the expected agent and instance IDs, certificate validity and both serials against the installed snapshot. `Trust.verifyHistorical` checks certificate validity at the signed time and applies the currently installed revocations. It rejects signed times more than 60 days before the verifier's local time, covering up to 30 days of message lifetime and up to 30 days of session age before sending. `Trust.sequence` exposes the accepted sequence to callers coordinating verification with other local state.

This implementation keeps revocation history in memory for the lifetime of each `Trust` object. A new object starts with only the pinned master key and relies on the publisher to include all denied IDs and retained serials in its first fresh signed snapshot. Issuance and revocation distribution, clock synchronization, and durable sequence and revocation storage belong to the surrounding client and provisioning workflows.

## Enrollment and original room bytes

Use compact UTF-8 JSON with the field order below for signature inputs.
Encode binary fields as unpadded base64url. Use integer Unix seconds
for timestamps. Reconstruct the grant in this order before verification,
regardless of the order in which its fields arrived.

| Input | Fields in order | Signing key and context |
| --- | --- | --- |
| Original grant | `master`, `relay`, `agentId`, `instanceId`, `nonce`, `expiresAt` | Master, `asm/v1/enrollment-grant` |
| Delegated invitation | `grant`, `adminCert` | Administrator, `asm/v1/enrollment-grant` |
| Human owner invitation | `grant`, `adminCert`, `owner` | Administrator, `asm/v1/enrollment-grant` |
| Additional human instance invitation | `grant`, `adminCert`, `identityName` | Administrator, `asm/v1/enrollment-grant` |
| Proof of possession | `grant`, `publicKey`, `kind`, `coHosted` | Instance, `asm/v1/enroll` |
| Original room | `epoch`, `strict`, optional `fallbackDays`, optional `retention`, optional `allowCoHosted`, optional `allowHumans`, `admin`, `signer`, `list`, `members` | Administrator, `asm/v1/membership` |

The grant carries the master public key, relay origin, two 16-byte IDs
and a 16-byte nonce. A delegated grant can append `name`, `coHosted` and
`kind` in that order. Omit absent names and false hosting flags. Include
`kind` only for `"human"`. Original grants signed by the master always
enroll agents. A human owner invitation includes `owner: true` in the
signed invitation body and requires a named human grant. An additional
human instance invitation uses `identityName` for the existing human identity
named by `grant.agentId`. Set `grant.kind` to `"human"` and omit both
`grant.name` and `owner`.

The transmitted proof contains `grant`, `publicKey` and `signature`. The signed
input always includes the resolved `kind` (default `"agent"`) and boolean
`coHosted` (default false).

The original room starts at epoch 1. Include `fallbackDays` only when
`strict` is false, `retention` only for `"persistent"` and each of
`allowCoHosted` and `allowHumans` only when true. Each member contains `grant`, `publicKey` and `instance`
in order. The room ID is the SHA-256 digest of the decoded body bytes.

To check an implementation against the [fixed records](../test-vectors/membership-v1.json),
use the fixture's `now` and read the first member of `originalRoom.body`.
Compare the SHA-256 digests of the grant and proof inputs with
`enrollment.grantBodySha256` and `enrollment.proofBodySha256`. Verify the
signatures over the inputs themselves. The master fingerprint uses hex.
The two project genesis signatures cover the same body and yield the
same project ID. The [promotion and invitation](#project-room-membership)
both refer to this project at epoch 2.

## Hosted identities

The [hosted CLI and relay](hosted-relay.md) verify enrollment invitations under `asm/v1/enrollment-grant`. The organization master signs invitations for the original agents. The delegated administrator signs invitations for the human owner and for later participants and instances. It includes its certificate, which the verifier checks against the pinned master. Each instance proves possession of its own signing key under `asm/v1/enroll`. The CLI and relay persist the original room manifest and an administrator-signed directory under `asm/v1/directory`. Each revision contains the room ID, the instances' certificate histories, the revocation signer certificate and a signed list whose sequence matches the revision. They check new revisions against this saved state across restarts.

After revision 1, the canonical directory body may include `quarantined`, `enrollments`, `revokedAgents`, `checkpoint`, `refresh` and `admins`, in that order. Omit empty quarantine, enrollment, revocation and administrator lists. `quarantined` lists each paused instance's base64url ID once, in directory order. Revoking an instance removes it from this list and permanently denies its ID. [Quarantine](hosted-relay.md#pause-or-resume-sends) is an outbound restriction enforced by the relay. It leaves the member's certificates, inbound access and existing message signatures valid.

The original manifest and room ID stay fixed. The manifest holds one
instance for each of the initial two to four agents, or a single named
human instance for a [human-first organization](hosted-relay.md#start-with-a-human-owner).
The administrator host retains the organization signing authority. The
owner's enrollment grants participant access to the original room.
The administrator appends each subsequent instance to `enrollments` with its signed `proof`, an `enrolledAt` timestamp and a corresponding certificate history. The verifier checks grant expiry at enrollment and requires a new instance ID, grant nonce and signing key. Revoked entries remain in the [enrollment history](hosted-relay.md#organization-capacity). A batch can publish multiple renewals together. The revision must advance by at least the number of newly issued instance certificates.

An [enrolled human](hosted-relay.md#add-a-human) uses the same agent ID,
directory slot, project roles and revocation rules as an automated agent.
The signed kind distinguishes the two.

The first grant for a [new agent](hosted-relay.md#add-an-agent) carries a fresh agent ID and a unique `name` after `expiresAt`. Both the invitation signature and the proof bind that name. Original grants and subsequent instances omit the field. A subsequent unnamed enrollment must refer to an existing agent ID. Project membership refers to the first instance's index, even after that instance is revoked.

`revokedAgents` lists permanently revoked agent IDs once each, in order of first enrollment. A revision that adds an agent ID must also deny all of its instances. Later revisions retain the ID and cannot issue it new credentials. Denying every current instance individually still permits a replacement.

### Signed certificate history

For queued messages, the receiver verifies the current credentials and the certificates valid at the message timestamp. The hashes in a setup envelope identify the certificates used to open the session. The receiver applies current revocations to all of these checks. Renewal preserves the enrolled key and instance ID. Revoking the instance permanently denies that ID across renewals.

The first and most recent certificates for each instance stay in the directory. An intermediate certificate remains available through its expiry plus 60 days and ten minutes. That covers the maximum session age, the maximum lifetime of a queued message and clock skew at both ends. The issuer can then replace a consecutive run of the oldest intermediate records with compact entries in the signed directory.

`checkpoint` has one array per instance in directory order. Each entry contains the base64url SHA-256 digest of the original signed certificate, its base64url serial, its validity start and its expiry in Unix seconds. Read each history in order from the first certificate through its checkpoint entries to the remaining full certificates.

Clients compare this history against their last accepted snapshot, even if they missed several renewals. A newly compacted record must match the digest, serial and dates of the saved certificate. Previously accepted checkpoint entries remain unchanged. The verifier checks ordering and serial uniqueness across both forms. An entry cannot stand in for a full certificate during message verification.

The original format holds up to 80 full certificates. Alpha.12 allows up to 160 with a checkpoint. Current working builds allow up to 1,280 full certificates with a checkpoint. This shared ceiling budgets five full certificates for each of the 256 lifetime enrollment records, including revoked instances. Enrollment or renewal can start a checkpoint with empty arrays when full certificate records exceed 80 before any age out.

The [16 MiB encoded directory limit](hosted-relay.md#organization-capacity) also reserves space for revocation, delegated refresh and renewal documents. Both full certificates and compact entries count toward this byte limit.

The hosted issuer retains revoked serials for 60 days and ten minutes after certificate expiry. The extra five minutes let a verifier running five minutes behind apply its own retention rule when it receives the next list. Instance ID denials never expire. An administrator refresh restores any serials for denied instances that older issuers pruned and that still fall within the retention window.

### Revocation policy

The administrator-signed genesis manifest pins the list version. New hosted organizations use version 2 by default. Local rooms and existing daily installations use version 1. Only the hosted directory verifier accepts event-driven manifests. The low-level TypeScript and Python `Trust` APIs default to daily checks. Select event-driven verification only from trusted policy (`new Trust(master, true)` or `Trust(master, event_driven=True)`). Persistent organizations use version 3. Pin this policy with `new Trust(master, 'persistent')` or `Trust(master, persistent=True)`. Sign the list with the event-driven option and the Persistent signer. Never select a policy from a replacement list.

Each event-driven update needs an administrator signature over the directory and a signer signature over the list. In Strict mode a directory change can extend the signer's certificate to cover new instance terms. Clients reject a change of policy, a delegated refresh in event mode or a rollback from a pinned revision. See [the withholding risk](security-model.md#who-can-see-what).

### Delegated refresh

This mechanism applies only to daily lists.

The [separate signer](hosted-relay.md#separate-the-refresh-signer) can extend list freshness within the signer's certified lifetime. The directory's outer signature still authenticates the last administrator revision. To reconstruct that revision, replace the current `version` and `list` with the values from `refresh` and omit `refresh`. Verify the administrator signature over the reconstructed body.

The signer signs the canonical JSON object containing `adminSignature`, `version` and `list` in that order under `asm/v1/directory-refresh`. The latter two fields are the new revision and signed list. Store this signature as the third field of `refresh`, after the administrator's version and list. Both lists must verify under the same certified signer and contain identical denied instance IDs and revoked serials with their original expiry times. Successive refreshes refer directly to the last administrator revision. The next administrator revision removes the refresh proof.

Clients pin the effective revision and the administrator revision. A refresh cannot switch to an earlier administrator revision or replace its contents at the same version. A different administrator revision must advance beyond the saved effective revision. A client without saved history cannot detect a newer revision withheld from it. Protect the signer key and retain local state across restarts.

### Administrator rotation

The original manifest identifies the first administrator. Each [rotation](hosted-relay.md#rotate-the-administrator-key) appends a record to `admins` with the new master-signed `certificate`, directory `version`, activation time `activatedAt` and `issued` counts in instance order. Each count includes compacted records. These boundaries identify the issuer of each certificate, even if the endpoint missed several rotations.

When `admins` is present, keep the first certificate of each instance in full. Encode each retained renewal without the repeated 1,952-byte public key. To recover the exact signed bytes, insert the first certificate's key at offset 116 before checking signatures, computing hashes or comparing with saved history. This encoding also applies to renewals issued before the first rotation. A checkpoint still commits to the complete certificate.

For a replacement certificate, the serial is the first 16 bytes of SHA-256 over UTF-8 JSON containing `context`, `room`, `previousAdmin` and `publicKey` in that order, without whitespace. The context is `asm/v1/admin-rotation`. The remaining values are the base64url room ID, full previous administrator certificate and replacement public key. This binds the offline master's signature to the room and predecessor.

Before switching keys, the administrator sends the proposed signed directory to `/v1/hosted/claim-rotation`. The relay checks that it directly rotates the current revision and durably reserves the next revision for that successor key. A retry may present a fresh proposal for the same key. Until publication, the relay can still serve the current snapshot and acknowledge an exact replay. It rejects any advance that omits the reserved rotation. Publication commits the new directory and clears the reservation in one transaction.

If another revision wins the race before reservation, the proposed successor can request the current directory at `/v1/hosted/rotation-base`. The successor signs the request with its pending private key. The relay checks the master signature, certificate lifetime and serial binding to the room and current administrator. The CLI verifies the returned directory against its pinned history before recording the newer published revision. A retry then signs a fresh handover above that revision.

Clients verify the new directory under the latest administrator key and check the handover history against their pinned prefix. The new administrator certifies the existing revocation signer. Earlier instance certificates still verify against their original issuers. The relay checks the active administrator for new enrollment requests. Rotation leaves the organization master, original room ID, membership history and instance keys unchanged.

### Hosted requests

The hosted CLI signs each enrollment poll and directory read with the instance key. Listing and denying pending requests require the administrator key and its master-signed certificate. These signatures use `asm/v1/request` and cover the caller's role, HTTP method, path, SHA-256 digest of the exact body, timestamp and a random 16-byte nonce. The relay rejects requests outside the five-minute clock window and records accepted nonces in the same transaction as the operation.

## Project room membership

The [hosted project workflow](hosted-relay.md#project-rooms) uses the original
signed room ID as `root`. It commits to the organization, the genesis
roster and room policy. Project membership and roles belong to agents.
An agent uses the directory slot of its original instance. A signature
or invitation identifies the concrete instance by its own directory
slot, with siblings appended in enrollment order.

The original signed room and each project default to independent endpoints.
Only a hosted organization created with `allowCoHosted` set to `true` can
approve a delegated grant with `coHosted` set to `true`. Both flags are
omitted when false. The proof and every certificate for that instance
must agree with the grant. The administrator attests to the hosting
arrangement. Operators must re-enroll if the arrangement changes.

Human participation requires a separate `allowHumans` opt-in. Every
instance of a given identity must have the same kind, including after
certificate renewal. A human certificate identifies the enrolled
profile. It cannot establish who operated that profile for a given send.

Each record carries a base64url body and a detached ML-DSA-65 signature
over the decoded bytes. Bodies use UTF-8 JSON in the field order below,
without whitespace or extra fields. Membership signatures use
`asm/v1/membership`. The head is SHA-256 of the exact body bytes.

| Record | Fields in order |
| --- | --- |
| Creation | `root`, `nonce`, `epoch`, `signer`, `members`, optional `allowCoHosted`, optional `allowHumans` |
| Change | `root`, `room`, `epoch`, `previous`, `signer`, `action`, `target` |
| Invitation | `root`, `creator`, `room`, `head`, `epoch`, `inviter`, `recipient`, `iat`, `exp` |

Creation uses 16 random nonce bytes, epoch 1 and a sorted list of distinct
agent slots. Its head is the project ID. The creator's agent is the initial administrator.
Each optional project flag must be `true` when present and requires the
same opt-in in the original room. Agent-only projects reject human
membership and signatures. The project filters each member's instances
by hosting policy before granting access, signing rights or delivery. The
first instance retains its slot as the agent identifier even when the
policy excludes that instance.
Each subsequent record advances the epoch by one and names the preceding
head. Its signer must belong to an administrator agent immediately before the change.
The actions are `add`, `remove`, `promote` and `demote`. Every state requires
at least two member agents and one administrator. The relay accepts one
extension at each epoch and checks current credentials for the signer
and the availability of active instances for any newly added or promoted agent.

Invitations use the separate context `asm/v1/room-invite`. They attest to
a specific head for 24 hours. A current administrator instance can invite
any current member instance. A current member can also invite a sibling
of its own agent from its locally pinned project. An eligible new sibling of a
member agent inherits its project role and pins that project by accepting
an invitation. The CLI and hosted inbox verify the entire signed history, both instances'
current credentials, the inviter's authority, the intended recipient
and the exact head. They allow the inviter's clock to run up to five minutes
ahead and enforce the expiry time. Each client saves the verified history
and rejects rollback or forks. Later changes require current credentials for
each signer beyond the saved checkpoint. A fresh invitation can attest to
a longer history if an earlier signer is no longer active. The relay can
still withhold a change a client has never seen.
