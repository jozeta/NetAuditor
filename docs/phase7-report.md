# Phase 7 report: ruleset builder and default-deny

## What works

- **Step 1: observation coverage.** The new pipe verb `ruleset-context` reports:
  - observation start and days;
  - collector starts (usually restarts);
  - the profiles seen;
  - when Windows Update service traffic was last seen (wuauserv, UsoSvc, BITS, DoSvc);
  - connections and programs.

  The page says what is still missing before the baseline is representative: 14 days, a restart, an update cycle, more than one network.
- **Step 2: application review.** `ApplicationReview` groups 30 days of history per program, service or package, with publisher and signature from the collector's file identities.
  - Concerns are scored and the riskiest apps come first: unknown or unverified program, unsigned or invalid signature, a file in a user-writable folder, a script host, uncommon ports, inbound traffic.
  - The user chooses Allow, Do not allow or Later for each application. Decisions are kept in `%LOCALAPPDATA%\NetAuditor\ruleset.json`, saved atomically.
  - A damaged project file is moved aside and reported; it is never silently overwritten. Synthetic data is never saved.
- **Step 3: generation.** `RulesetGenerator` makes one rule per approved application, direction and protocol, with Strict, Balanced and Broad choices.
  - Each choice has an explanation, and each rule has a recommendation with a reason.
  - Rules apply only on the profiles where the traffic was seen.
  - Inbound rules start excluded. A script host is never offered Broad.
  - A choice that cannot be used is never recommended. When no choice can be used, the rule starts excluded and says so.
- **Step 4: Windows essentials and existing rules.**
  - **Essentials:** Windows' own Core Networking rules (names read from this computer), plus our rules only where Windows has none:
    - time, Windows Update, Defender, certificates, NCSI;
    - Kerberos and LDAP when the computer is domain-joined.

    Each essential states its source and is marked **Untested** until the VM experiment has run.
  - **Existing rules:** each allow rule is advised Keep, Replace or Disable, based on its usage class. "Allows every program to any destination" is checked first.
    - A rule counts as this app's own only when it matches a recorded RuleHelper change exactly. A copied marker is not enough.
    - Group Policy and MDM rules go on a copyable change list for the administrator.
- **Step 5: simulation.** The `ruleset-simulate` verb replays 30 days of history against the planned configuration: the current rules, plus new rules, minus the disabled ones, with the planned defaults.
  - It reports per program what is allowed, blocked or unknown, now and as planned.
  - Each connection is evaluated on the profile it was seen on. The page says when the chosen profile has no recorded traffic.
- **Step 6: local route.**
  - `RoutePlanner` chooses the route from the management state. A managed computer gets the administrator route, and local apply is disabled.
  - `LocalStepPlanner` builds one change set for a single profile, for outbound, inbound, or both. The order is:
    1. rules first: create, update an older version of ours, or remove our ruleset rules no longer in the plan;
    2. then enable and disable;
    3. defaults last.

    A rule removed in the set is never enabled or disabled in the same set. The validator also refuses this.
  - The set always carries a 10-minute automatic rollback. RuleHelper registers the SYSTEM rollback task before applying. "Confirm it works…" on the Changes page cancels the rollback through RuleHelper (`--confirm`).
  - A Remote Desktop session gets a warning.
  - "Return to the previous configuration…" restores the backup taken before the first ruleset change.
- **Blocked list.**
  - Repeated entries are grouped (×N).
  - "Create a rule…" opens the rule builder; it is offered only when the program path is known and the protocol is TCP or UDP.
  - "Mark as intentionally blocked" can be undone.
  - The app shows one quiet notification per newly blocked program: no sound, no buttons, at most every 15 minutes, off in synthetic mode, and it can be turned off (`NotifyNewlyBlockedPrograms`). Programs marked as intentionally blocked get none.
- **Drift check.** The `drift-state` verb returns a compact snapshot: rule fingerprints, defaults, firewall on or off per profile, exempted interfaces, and program publisher, signature and SHA-256.
  - The accepted baseline is taken after applying, or with "Accept the current state".
  - Highlighted items:
    - a new allow rule (also one that carries our marker);
    - a loosened default;
    - a profile with the firewall turned off, or a newly exempted interface;
    - a removed, disabled or changed block rule;
    - a changed publisher;
    - a replaced, or no longer hashable, file that is not validly signed.
  - Also reported, without a highlight: unused rules, and rules broader than their use. The check never reverses anything.
- **Collector.**
  - The ruleset verbs are read-only.
  - Change records are trusted only from a folder that is not a link, is owned by SYSTEM or Administrators, and only they can write to. Each file is read with a size limit. Otherwise no rule is recognised as ours.
- **RuleHelper hardening (from reviews during this phase):**
  - **Locking:** an admin-only lock file replaces the global mutex, which a standard user could squat. Confirm and restore take the lock too, and reload the record from disk.
  - **Restore:** refused while a later change waits for confirmation.
  - **Undo:** the original is marked undone only after the undo is verified.
  - **Unreadable records:** an unreadable record blocks only if its rollback task really exists, so a standard user holding the file open cannot block an administrator.
  - **Writes:** records are written atomically.

## Tests

- `dotnet test NetAuditor.slnx`: **515 total, 508 passed, 7 skipped** (the VM and elevation tests).
- Core ruleset tests cover:
  - review order;
  - generation: levels, profiles only where seen, script hosts, no unusable recommendation;
  - essentials;
  - existing-rule advice, including copied markers;
  - simulation;
  - the step planner: update an old version, remove a stale rule, defaults last, one profile;
  - drift: firewall off, block-rule loss, copied marker, replaced unsigned file, unreadable hash;
  - persistence;
  - the validator refusing operations on a rule removed in the same set.
- **UI automation on synthetic data (50,000 rows):**
  - the Ruleset item opens with observation coverage and a "not ready" explanation;
  - 10 applications, riskiest first; three set to Allow;
  - 6 generated rules for 3 applications. Inbound rules are unchecked and powershell.exe is limited to Strict;
  - 8 essentials and 21 existing rules;
  - simulation: 8 program rows;
  - Apply handed a "Default-deny outbound on the Public profile" set to the simulated RuleHelper. The Changes row showed "waiting for confirmation", and "Confirm it works…" cleared it;
  - drift: 129 differences, all unused-rule notices from the synthetic usage, none highlighted;
  - Blocked: "Mark as intentionally blocked" marked the row. "Create a rule…" was correctly not offered for an entry without a program.

## Could not be verified (needs the disposable VM)

- Any firewall write, including the ruleset change set, the rollback task firing after 10 minutes, `--confirm`, and restore. The spec's tests are: cut the network, kill the app, and restart during the countdown.
- **The Windows Update experiment** and every essential marked **Untested**: whether Windows Update, Defender, certificate checks, time and NCSI keep working under default-deny outbound with only these rules.
- The elevated RuleHelper user interface, and the UAC prompt.
- The collector's trusted-folder check on a real installation. It is written for `ProgramData\NetAuditor`, created by the installer in Phase 9.
- The notification text, as shown by Windows.

## Deviations

- **Simulation speed:** replaying 50,000 synthetic connections takes about 14 s in the app. The page shows a progress line. If real histories are larger, it could be cached per plan later.
- **Installed-but-unused applications** (read from the Uninstall registry) were not added. The review lists only programs seen on the network.
- **Admin route:** the administrator's package (step 6 for managed computers) is a copyable change list only. The GPO and Intune packages follow in Phase 8.
- **Drift baseline:** the snapshot lives in the user's project file, not in the collector. It is a record for the user, not a security boundary. The firewall itself is what the drift check reads.
