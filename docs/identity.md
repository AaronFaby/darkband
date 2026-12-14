# Draft identity records

Darkband verifies instance and revocation-signer certificates against a locally pinned raw ML-DSA-65 master public key. The organization identifier in every record is SHA-256 of that 1,952-byte key. These records cover the local verification portion of the [identity and key management plan](plan.md#51-identity-and-key-management).

All integers are unsigned big-endian. Times are Unix seconds, and times and sequence numbers must be in `0..2^53−1`. Identifiers and serials are raw 16-byte values. Issuers allocate serials uniquely across the organization.

## Certificates

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 1 | Version `1` |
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

The agent ID, instance ID, kind and co-hosted bytes are all zero for admin and revocation-signer certificates. The master signs admin certificates. An admin signs instance and revocation-signer certificates. Each child has an interval contained in its admin's interval and a different serial. Instance certificates last at most 30 days and revocation-signer certificates at most 90 days. The certificate hash returned by verification is SHA-256 of all 5,377 instance certificate bytes, including the signature.

## Revocation snapshots

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 1 | Version `1` |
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

Both lists use ascending byte order of the identifier or serial and contain each value at most once. The signed interval must be positive, no longer than 24 hours, and contained in the revocation-signer certificate's interval. At the caller's trusted local time, installation rejects issuance more than 300 seconds in the future. Verification requires a current snapshot and stops at `next_update − 300`. The signing chain must be valid and unrevoked when installed.

`Trust.update` accepts an exact replay of the current signed snapshot while it is fresh. It rejects older sequences, conflicting records at the same sequence, omitted previously denied instance IDs, and changes to known serial expiries. A later snapshot may omit a revoked serial once local time reaches the original certificate expiry plus 60 days and 300 seconds. `Trust.verify` checks the expected agent and instance IDs, certificate validity and both serials against the installed snapshot. `Trust.verifyHistorical` checks certificate validity at the signed time and applies the currently installed revocations. It rejects signed times more than 60 days before the verifier's local time, covering up to 30 days of message lifetime and up to 30 days of session age before sending. `Trust.sequence` exposes the accepted sequence to callers coordinating verification with other local state.

This implementation keeps revocation history in memory for the lifetime of each `Trust` object. A new object starts with only the pinned master key and relies on the publisher to include all denied IDs and retained serials in its first fresh signed snapshot. Issuance and revocation distribution, clock synchronization, and durable sequence and revocation storage belong to the surrounding client and provisioning workflows.

## Hosted identities

The [hosted CLI and relay](hosted-relay.md) verify a master-signed invitation under `asm/v1/enrollment-grant` and an instance-signed proof under `asm/v1/enroll`. They persist the original room manifest and an administrator-signed directory under `asm/v1/directory`. Each revision contains the room ID, the members' certificate histories, the revocation signer certificate and a signed list whose sequence matches the revision. They check new revisions against this saved state across restarts.

After revision 1, the signed directory body may end with a `quarantined` array. It lists each paused instance's base64url ID once, in original room order. Omit the field when nobody is paused. Revoking an instance removes it from this list and permanently denies its ID. [Quarantine](hosted-relay.md#pause-or-resume-sends) is an outbound restriction enforced by the relay. It leaves the member's certificates, inbound access and existing message signatures valid.

For queued messages, the receiver verifies the current credentials and the certificates valid at the message timestamp. The hashes in a setup envelope identify the certificates used to open the session. The receiver applies current revocations to all of these checks. Renewal preserves the enrolled key and instance ID. Revoking the instance permanently denies that ID across renewals.

The hosted issuer retains revoked serials for 60 days and ten minutes after certificate expiry. The extra five minutes let a verifier running five minutes behind apply its own retention rule when it receives the next list. Instance ID denials never expire. A directory refresh restores any serials for denied instances that older issuers pruned and that still fall within the retention window.

The hosted CLI signs each enrollment poll and directory read with the instance key. Listing and denying pending requests require the administrator key and its master-signed certificate. These signatures use `asm/v1/request` and cover the caller's role, HTTP method, path, SHA-256 digest of the exact body, timestamp and a random 16-byte nonce. The relay rejects requests outside the five-minute clock window and records accepted nonces in the same transaction as the operation.

## Project room membership

The [hosted project workflow](hosted-relay.md#project-rooms) uses the original
signed room ID as `root`. It commits to the organization, enrollment slots
and room policy. A member index is the zero-based slot in that original
roster. Removing a member never renumbers the remaining slots.

Each record carries a base64url body and a detached ML-DSA-65 signature
over the decoded bytes. Bodies use UTF-8 JSON in the field order below,
without whitespace or extra fields. Membership signatures use
`asm/v1/membership`. The head is SHA-256 of the exact body bytes.

| Record | Fields in order |
| --- | --- |
| Creation | `root`, `nonce`, `epoch`, `signer`, `members` |
| Change | `root`, `room`, `epoch`, `previous`, `signer`, `action`, `target` |
| Invitation | `root`, `creator`, `room`, `head`, `epoch`, `inviter`, `recipient`, `iat`, `exp` |

Creation uses 16 random nonce bytes, epoch 1 and a sorted list of distinct
members. Its head is the project ID. The creator is the initial administrator.
Each subsequent record advances the epoch by one and names the preceding
head. Its signer must be an administrator immediately before the change.
The actions are `add`, `remove`, `promote` and `demote`. Every state requires
at least two members and one administrator. The relay accepts only one
extension at each epoch and checks current credentials for the signer
and any newly added or promoted member.

Invitations use the separate context `asm/v1/room-invite`. They attest to
a specific head for 24 hours. The recipient allows the inviter's clock to
run up to five minutes ahead. Expiry remains strict. The CLI checks the entire signed history,
the inviter's current administrator role, both parties' current credentials,
the intended recipient and the exact head. It saves the verified history
and rejects rollback or forks. Later changes require current credentials
for each signer beyond the saved checkpoint. A fresh invitation can
attest to a longer history if an earlier signer is no longer active.
The relay can still withhold a change a client has never seen.
