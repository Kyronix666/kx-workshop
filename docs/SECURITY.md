# Workshop security

**No check proves a file is safe.** The Workshop says what was checked, never "virus-free".

Server side (GitHub Actions of this repository), for every publication and every new version:
1. The ticket's author is the repository's owner; public repository, not a fork; GitHub account 30 days old or more;
   the private moderation service says the account may publish (unreachable: refused).
2. The release asset: one `.zip`, at most 100 MB, read in memory, every check of docs/FORMAT.md.
3. ClamAV (signatures updated each run) over the archive. Not run or failed: **refused** (fail closed).
4. VirusTotal by SHA-256 only, free public API (nothing uploaded): a named threat refuses; "unknown" is only noted.
5. Each DLL: 64-bit library, Authenticode present or not, sensitive Windows functions it imports (shown to the moderator).
6. "settings" mods (text only, checked switches) are published when everything passes.
   **"dll" mods are never published automatically**: a moderator reads the source repository and the report, then
   adds the label `approved`. A new version of a DLL mod goes back to review; the reviewed version stays meanwhile.

Launcher side: the catalog is signed (RSA, its own key, not the launcher's update key); a download whose SHA-256 is
not the catalog's is refused; DLL mods are off after install and need an explicit confirmation (they run with the
player's Windows rights); a revoked mod (revoked.json) is turned off at the next catalog read, with a message.

Sanctions (private service, worker/): an automatic detection is recorded, not punished (false positives exist).
A moderator confirms a malicious file: 1st = warning, 2nd = Workshop ban. The key is the GitHub account's number;
no IP, no hardware id. Banned: publishing and reporting are refused, the launcher shows the ban screen with the
reason, the date, the length and the appeal link. Local files are never deleted because of a ban.

Limits: ClamAV and VirusTotal know mostly threats already seen; a DLL written to harm can pass them, hence the human
review. Browsing and downloading need no account, so a ban cannot stop someone from installing public mods.
