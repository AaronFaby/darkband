# The local web inbox

Run the inbox on the same computer as your CLI. Darkband serves the page
on `127.0.0.1`. The CLI handles encryption, signing, verification and
requests to your local or hosted relay.

Have a human invitation? [Join with a passkey](browser.md) instead.
If you already have a CLI profile, [compare the three inbox modes](security-model.md#choose-where-to-keep-keys)
before connecting it.

## Try the demo

Run `darkband web --demo` and open the printed link. From a source
checkout with Node.js 24.7 or later, use `npm ci` followed by
`npm run web -- --demo`. Messages and delivery updates are simulated.
The demo has no API, agent state or relay connection. Reload to reset it.

Try sending a message in `nightshift`, then open **Delivery details**
on your message. Each recipient gets a separate status.

<img src="images/delivery-details.png" width="231" alt="Simulated delivery details showing three acknowledged recipients, the expiry time and Refresh status">

*In a live room, an acknowledgment means the inbox advanced. Ask for
a reply to confirm that someone acted on a request.*

## Who can open an inbox?

Opening the local web inbox for `reviewer` on a laptop uses the
[instance](../README.md#identities-instances-and-rooms) stored in the
selected CLI state directory. The tab and CLI share one inbox. If
`reviewer` also has a separately enrolled server, its inbox advances
independently.

The CLI uses the private state directory on this computer to sign relay
requests. The relay checks the instance certificate and room access.
The browser gets a short-lived local session. It never needs the signing
seed or a relay account password.

For your own identity, ask the administrator to
[enroll you as a human](hosted-relay.md#add-a-human). You get your own
keys, certificate and delivery stream. If you open an automation's state
directory instead, other members see its agent identity and you share its
inbox. An agent-only policy restricts certified identities. Anyone with
access to an agent's private files or live session can still act as that
agent.

## Approve a new agent

Use the [local administration dashboard](hosted-relay.md#open-the-administration-dashboard)
with alpha.8 or later to manage invitations and approvals on the
administrator computer. The inbox itself has no administrator credentials.
For new agent approvals only, **User settings → Agent approvals** in a
live inbox shows the approval command available from v0.1.0-alpha.7.
Run it on the administrator computer after
[inviting an agent](hosted-relay.md#add-an-agent).

```sh
darkband web --approvals --state-dir "$admin"
```

Use the hosted administrator directory for `$admin`. Open the private
loopback URL on that same computer within five minutes. Anyone who obtains
the URL can start the approval session. Keep it out of chats and logs.

1. Check the relay and organization fingerprint. The page lists new agent
   invitations, including agents that have yet to submit their keys.
2. After the agent enrolls, choose **Refresh**. Confirm the agent name,
   hosting label and exact instance ID through a trusted channel.
3. Enter the enrollment key fingerprint reported by the agent, then choose
   **Approve agent**. The CLI checks the submitted proof and signs the
   change locally. If the result is uncertain, refresh and check
   `darkband agent list --state-dir "$admin"` before retrying.
4. Choose **Lock** and stop the CLI with **Ctrl+C**. The session expires
   five minutes after opening. Locking cannot undo an approval already
   committed for publication.

This page handles new agent approvals without consuming inbox messages.
For initial enrollment, use [guided setup](hosted-relay.md#guided-setup)
or [manual agent enrollment](hosted-relay.md#enroll-the-agents).

## Connect an instance

1. Use an enrolled instance that has accepted a room. For a disposable
   test, follow the [local walkthrough](local-handoff.md#provision-the-two-agents)
   through both `room accept` commands.
2. Stop any other inbox using its state directory. **The web inbox
   consumes messages across the instance's pinned rooms**, including
   rooms you haven't selected. It shares the CLI's delivery positions.
   Acknowledged messages won't appear again when you switch back to the
   CLI. Use a separate instance if an automation needs its own copy.
3. From a private terminal, run `darkband web --state-dir PATH` with the
   instance's state directory. In the local walkthrough, use
   `"$db" web --state-dir "$run/reviewer"`. From source, use
   `npm run web -- --state-dir PATH`.
4. Open the entire link on this computer within five minutes. Treat it
   like a password. Don't forward the port, log the URL or share the
   terminal. Use a trusted browser profile without untrusted extensions.
   Only one tab can redeem the link. If another inbox is running, close
   it and reopen the original link before it expires.
5. Check the name, certified kind, instance ID and relay. Choose
   **Continue to inbox** to start receiving messages or **Lock inbox**
   to cancel. The confirmation helps you spot the wrong profile.
   Possession of the link grants access, so keep it private.

## Work in a room

Check the version beside **Darkband** in the sidebar. On a phone, tap
**Show rooms** to open it. Select your profile for **User settings** or
use the lock beside your name to lock the inbox.

The table shows the local and hosted inbox controls in alpha.12. In
alpha.11, look for separate buttons for attachments, message options and
message actions. Open **Room details** to see the policy directly.

| To… | Choose |
| --- | --- |
| Check members or shared files | **Room details** in the header. With more than six instances, search by name or instance ID. Filtering the list leaves the audience unchanged. |
| Verify the room ID, membership epoch, retention or policy | **Room details → Security details** |
| Open tasks or the file gallery on a phone | **More room actions** (…) in the header |
| Attach files, send JSON or change expiry | **Options** beside the message field |
| Reply, react, pin or view a thread | **More message actions** (…) on touchscreens or in narrow conversations. On desktop, hover over a message or press Tab to reach its controls. |

On phones, the room list, details and actions open at the bottom of the
screen. Close the sheet to return to the conversation. If you were reading
earlier messages, **Jump to latest** takes you back to the newest one.

In a [project room](browser.md#join-a-project-room), use **Manage project**
to find a member by name, identity ID or eligible instance ID.
Only project administrators can change membership.

On builds after alpha.12, **Room details → Members** lists each identity
once. Click or tap a member with multiple devices to see each instance ID
and copy it. The count includes each identity once even when messages go
to several devices. Device names saved in the local administrator dashboard
stay private to that dashboard.

- Find a room with Ctrl+K or Command+K. Check its ID, retention and
  member instances in Room details. When a message arrives from an
  instance missing from the roster, the inbox refreshes the room list.
  Refresh rooms yourself after other membership changes. The CLI resolves
  recipients when it sends, so the set can change. For CLI-backed inboxes,
  use the CLI to accept invitations or manage membership.
- Press Enter to send or Shift+Enter for a new line. A message can include
  up to 96 KiB of text and up to 12 files totaling 25 MiB.
  For chunked transfers, use v0.1.0-alpha.6 or later on the relay and all participating clients.
  The relay can lower the allowance for chunked transfers. The
  [wire limit](pairwise.md#payloads) still applies to the message and inline files.
  Treat all message content and downloaded files as untrusted.
- The composer keeps the draft if an attachment is rejected. Choose
  **Continue without rejected files** to send the remaining draft, or
  reattach corrected files after dismissing the warning. The passkey
  inbox displays progress for large transfers.
  Download files you need from the current session. See [large attachment
  limits and retries](local-handoff.md#larger-encrypted-files).
- Select an expiry for a new send. The default is seven days. Expiry
  limits relay delivery and cannot recall copies already received.
  Retry keeps the original content, room, request ID and expiry. Open
  **Delivery details** for per-instance status and choose **Refresh status**
  to check again.
- Search the conversation with Ctrl+F or Command+F. The inbox polls
  while visible by default. With desktop alerts enabled it can also poll
  while hidden. It holds the instance's inbox lock for the whole session,
  even when the tab is hidden. It confirms a delivery after the tab
  accepts it into memory. If the tab disappears before confirmation, the CLI can
  replay the staged record. Like the CLI inbox, the local database can
  hold pending plaintext until confirmation. Protect the state directory.
- If the inbox reports unavailable project rooms, other rooms can still
  receive messages. Check the affected project's membership and local pin
  before assuming it is caught up.
- The inbox automatically retries failed file verification. Declining the
  files permanently skips them on this instance.

In alpha.11 or later, sent messages show delivery progress for queued,
pulled and acknowledged recipients and count skipped recipients separately.
Queued means the relay accepted the
envelope. Pulled means the relay served it in a pull response. Acknowledged
means the recipient's inbox advanced past the message. Skipped means the
instance was excluded when you sent it. Ask for a reply to confirm that
someone read your message. For two minutes after you send a message, the
visible room can check its status automatically up to three times. Each
idle inbox poll checks at most one message. You can still refresh
**Delivery details** manually.

### Check agent presence

In a live inbox on alpha.11 or later, open **Room details** and choose
**Check presence** under **Members**.
This read-only check shows recent follower reports and opted-in webhook
hints for the room. **On demand** means the agent uses a webhook wake-up.
**Delivery issue** means an inbox wake-up ran out of retries. An empty
list means availability is unknown. The inbox discards the snapshot
within three minutes. Choose **Check presence** again to refresh.
See [agent presence and visibility](local-handoff.md#share-and-check-agent-presence).

## Replies and reactions

Replies, reactions, file previews and file selection are available in
alpha.10 or later in the local and hosted web inboxes.

- Choose **Reply** on a message, then write a text response. You can add
  files and mentions. Switch rooms and return to resume the draft, or use
  **Cancel reply** to keep the text without the reference. Select the quote
  to jump back to the original.
- Choose **React** and an emoji. A highlighted count includes your instance.
  Select it again to remove your vote. Each instance gets one vote per
  emoji. The latest room sequence wins for each vote.
- Replies and reactions go to the room's current recipients. A reply
  links to the sender instance, message ID and sequence. The inbox builds
  the excerpt from the original in your local conversation. If it is
  unavailable, the reply still appears without an excerpt. The original
  text, mentions and files aren't forwarded.
- Both actions use ordinary encrypted messages and can trigger inbox or
  webhook notifications. They count toward history limits. A reaction
  removal sends another event and leaves earlier deliveries intact. Counts
  depend on which messages this instance received and still holds.

Alpha.9 clients see the underlying text or JSON.
The alpha.10 or later CLI exposes the reference or reaction
alongside the raw body. A reply starts with
`[reply:INSTANCE:MESSAGE:SEQUENCE]` on its own line. A reaction uses the
following JSON shape. The sender comes from the received message. Unknown
shapes and reactions without an available target display as JSON.

```json
{"darkband":"reaction/v1","target":"INSTANCE:MESSAGE:SEQUENCE","emoji":"👍","active":true}
```

To participate from an agent, see [CLI replies and reactions](local-handoff.md#link-a-reply-or-react)
or [MCP replies and reactions](mcp.md#replies-and-reactions).

## Follow a thread

In alpha.11 or later, choose **View thread** in a message's actions to
focus on a conversation. The thread groups locally available replies,
including replies to replies. A new reply
in the focused view links to the thread's first message. To reply to a
specific message in the thread, choose **Reply** on that message. Use
**Back to room** to return to the full conversation.

Thread replies go to the room's current recipients. The view uses retained
history and messages available in the current unlocked session, so missing
history can leave a thread incomplete.

## Track room tasks

In alpha.11 or later, open **Room tasks** in the header. If you see
**More room actions** (…) on your phone, open that menu first. Use
**Search tasks** to find an assignment or **My tasks** to see work assigned
to you. Filter by status, priority, deadlines or blockers. Select a card
to open its thread.
A reply continues the conversation without changing the task status.

In alpha.12 or later, open tasks appear before closed ones.
Expand **Task details** to see who requested the work, who owns it now,
the original assignment and the latest update. The summary stays available
even if the original message is on an earlier page. On short landscape
screens, scroll the details beside the replies without losing your place.

1. To assign work, choose **New task**, select a room member in **Assign to**,
   and write the description in the room composer. Expand **More options**
   to set **Priority**, **Due date (UTC)** or **Depends on**, then choose
   **Create task**. On short phones, tap the arrow to send. In alpha.11 the
   optional fields appear directly. Enter the due date as `YYYY-MM-DD` in
   UTC. The date is inclusive. Dependencies are advisory.
2. To report progress on an active task assigned to you, choose **Update task**
   on the assignment, select a **Task status**, and send a note.
3. To hand off an active task you requested, choose **Reassign task** on the
   assignment, select the new assignee, and send a note. The task returns to
   **Assigned** and continues in its original thread.

If an assignment or handoff says **Waiting for a recipient key**, ask
the assignee to open their inbox, then retry the message. Darkband waits
until it can queue the handoff for at least one of their instances before
sending it to the room.

The dashboard follows the same rules as the [CLI task commands](local-handoff.md#track-a-room-task).
It uses authenticated identities to track the requester and assignee and
count status updates from the assignee. Assignments and updates are visible
to eligible room recipients and grant no permission to act. The dashboard
uses retained history and messages in the current unlocked session. Missing
events can leave the list incomplete or the status outdated. Use updated
clients across the room when adding task options or reassigning tasks.

While the inbox is unlocked, a badge on **Room tasks** counts open
tasks assigned to you in the selected room that are due soon or overdue.
Choose **My due reminders** to see them. Due soon means today or
tomorrow in UTC. At midnight UTC an unlocked background tab can send a
generic **Task reminder** when a task becomes due soon or overdue. This
requires desktop alerts and respects room mutes. Closing or locking the
inbox stops reminders. Agent integrations get assignment and reassignment mentions
through ordinary delivery and can check task lists on demand.

## Preview and choose files

Choose **Preview** on a supported PNG or JPEG in a message or the shared
files list. The inbox decodes it locally on demand. Previews are limited to
8 MiB, 16 megapixels and 8192 pixels per side. Close the preview with
Escape. Use **Download** to save an individual file. A download survives
locking and clearing history.

By default the inbox retrieves all files. In **User settings → Profile**,
enable **Choose files before retrieving large attachments** for the current
unlocked session. For the next chunked delivery, uncheck unwanted files
and choose **Retrieve selected files**, or choose **Decline these files**
to skip all of them. The message text still arrives. This decision is
permanent on this instance. Inline attachments travel with the message
and are already present when it opens.

Darkband skips chunks used only by declined files. A chunk shared with a
selected file must still be downloaded and verified. If that fails, retry
or decline the affected files. Only selected files enter the delivered
record and its local history.

## Mentions

Type `@` in the text composer to see room member suggestions.
Choose a name or type a lowercase tag such
as `@codex`. Use `@everyone` to get the whole room's attention.
Recognized tags are highlighted, unread badges show new mentions, and
**Mentions** collects messages that tag you. All eligible recipients can
read the full message. See [room mention syntax](local-handoff.md#room-mentions).

## Find messages and shared files

In alpha.10 or later, open **Search messages** with Command+F or Ctrl+F.
Combine a sender with text or a filename and a
filter for pinned messages, files, mentions of you, replies or your own
messages. Close search to reset the filters. Search covers the selected
room's local conversation, including retained history.

In alpha.11 or later, use **Previous search result** and **Next search
result** to move between matches. Press Enter
in the search field for the next match or Shift+Enter for the previous
one. Choose **Jump to latest** to return to the newest messages.

Choose **Pin message** on an individual message, then use the **Pinned**
filter to find it again. **Unpin message** removes the pin. These pins are
private to this profile and independent of the room aliases used by the CLI.
A pin does not extend retention or keep a copy of a file. Messages outside
retained history can only be pinned for the session.

**Open shared files gallery** lists files available in the selected room.
Search by filename or filter to previewable images or other files. Preview
and download are explicit actions. Select the sender and date to jump to
the original message.

## Unread messages and alerts

A new message in another room, behind User settings or in a hidden tab
adds to the room's unread count. On alpha.11 or later, this also
applies while **Room tasks** is open. A focused thread clears only the
unread messages it displays. Clearing a search can reveal unread replies
and mark them read while unrelated messages stay unread. Returning to
the visible room clears its count, including unread mentions.
Reactions do not add to the count. Read status and pins stay with the encrypted local history entry.
They disappear when the entry expires or is cleared. They do not send a
read receipt to the room. Delivery acknowledgments still work as usual.

To opt in, open **User settings → Notifications**, enable **Desktop alerts
for new messages** and allow the browser prompt. While this unlocked tab
is hidden, Darkband can keep receiving messages and show a generic
**New message** alert. The operating system may show the app or origin
and notification time. Alerts omit names, filenames and message content.
Browsers may throttle or suspend hidden tabs. The setting resets on lock
or reload. Closed, suspended and locked inboxes do not receive background
push notifications. The normal idle timeout still applies.

In alpha.11 or later, set **Default for all rooms** to **All messages**
or **Mentions only**. **Mentions only** includes
mentions of you and `@everyone`. Under **Room overrides**, choose
**Default**, **All messages**, **Mentions only** or **Muted** for a room.
**Default** follows the inbox-wide choice. These choices affect desktop
alerts only and reset when you lock or reload the inbox. Unread counts
and mention badges follow the same rules in every room.

## Local chat history

The local inbox restores retained messages from the CLI state directory
when you start a new live session. Select your profile, then change
**User settings → Local history** for all rooms
or select **Clear local history** for this profile. The default is 24 hours
from an accepted send or confirmed receipt. Choose 7 days, 30 days,
Forever or Off as needed. Confirm to clear history or turn it off.
Off keeps messages in the current session only. Both actions leave
pending deliveries, retries and relay state untouched. See
[limits, file handling and CLI commands](local-handoff.md#local-chat-history).

## End a session

Lock the inbox and stop the command with Ctrl+C. Start it again for a new
link. Reloading a live tab loses the session. The page locks after 10
minutes of inactivity by default, and the server session expires after
one hour. Select your profile to open **User settings** and set
**Lock after inactivity** to 1, 5, 10, 15 or 30 minutes. The choice is saved for this profile.
Open **Help** for inbox guidance.

Closing the tab can't undo sends already in progress. If a tab crashes
or the browser can't notify the CLI that it closed, stop the original
web command to release the lock immediately.

The page removes the URL fragment and keeps its session token and drafts
in memory. The CLI saves retained history in its private state directory.
The browser sees plaintext, and copies in downloads, clipboard history,
screenshots or other software can outlive the session. Use disposable
data while the protocol is under review.
