# Mod format (Kyronixx Workshop, format 1)

A mod is **one `.zip` asset of a GitHub release** of the author's public repository, tagged `v<version>`.
Nothing is uploaded to us: the catalog keeps the asset's link and its SHA-256, and the launcher installs
only an asset whose SHA-256 is the catalog's (an asset replaced after the check is refused).

## Archive
```
mod.json          required, at the root
settings.txt      "settings" mods: the switches
bin/*.dll         "dll" mods: 64-bit Windows libraries, only in bin/
README.md, LICENSE, *.txt, *.json, *.png, *.jpg   allowed
(dll mods also: *.ini, *.toml, *.cfg)
```
Refused: absolute paths, `..`, drive letters, links, device names (CON, NUL…), encrypted entries,
duplicate names, more than 2,000 entries, over 100 MB packed or 500 MB unpacked, an entry compressed more
than 200:1 (archive bombs), and any `.exe .bat .cmd .ps1 .vbs .js .msi .scr .lnk .reg .sys …` or Windows
code under another name.

## mod.json
```json
{
  "id": "bright-nights",            // 3-40 of a-z 0-9 -, never changes, one author
  "name": "Bright Nights",          // 3-60 characters, says what it does
  "version": "1.0.0",               // = the release tag without "v"
  "type": "settings",               // "settings" or "dll"
  "description": "…",
  "engine_min": "2.9.0",            // optional: oldest launcher/engine it works with
  "game_compat": "",                // optional
  "depends": [],                    // optional: other mod ids
  "source": "https://github.com/you/your-mod-source"   // required for "dll"
}
```

## settings.txt ("settings" mods)
Lines `VICTORY_NAME=value` (and `#` comments). Values: letters, digits and `. , : _ + -` only.
Not allowed: switches naming a path, a file, a folder, something loaded or the adapter
(`…DIR`, `…PATH`, `…HOME`, `…FILE`, `…DLL`, `…LOAD…`, `…MOD…`, `…EXE`, `…URL`, `…LOG`, `…DUMP`,
`…ADAPTER`, `…STREAMLINE…`, `…HOT_AB`, `…ICON`).

## Where the launcher puts it
`%VICTORY_HOME%\workshop\<id>\<version>\` (unpacked) and `%VICTORY_HOME%\workshop\installed.json` (inventory).
Enabled "dll" mod: each `bin\*.dll` is copied to `%VICTORY_HOME%\mods\ws-<id>-<name>.dll` (the folder the
engine loads). Enabled "settings" mod: its switches are given to the game at the start.
Mods put by hand in `%VICTORY_HOME%\mods\` are left alone and shown as "installed by hand, not checked".
