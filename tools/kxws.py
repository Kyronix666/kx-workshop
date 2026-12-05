"""Kyronixx Workshop, server side (runs in GitHub Actions, and locally for tests).

Subcommands
  check-zip <zip>                         the archive checks alone (exit 1 when refused)
  submission --event <event.json>         a publication ticket: fetch the author's release, check it, write
                                          pending/<id>.json or mods/<id>.json, print the verdict as JSON
  approve --id <id>                       a moderator's approval: pending/<id>.json -> mods/<id>.json
  refresh                                 every published mod: a newer release is checked like a submission
  build --out <dir> [--key <xml|pem>]     catalog.json (+ .sig) and the images, for GitHub Pages

Nothing here trusts the author: the ZIP is read in memory, never extracted to disk; every name, size and
type is checked; native code is never published without a moderator's approval; a failed or unavailable
check refuses (fail closed). See docs/FORMAT.md and docs/SECURITY.md.
"""
from __future__ import annotations

import argparse, base64, datetime as dt, hashlib, io, json, os, re, shutil, subprocess, sys, tempfile
import urllib.error, urllib.request, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORMAT = 1

# ---- limits (docs/FORMAT.md) ------------------------------------------------------------------------
MAX_ZIP = 100 * 1024 * 1024          # the release asset
MAX_UNPACKED = 500 * 1024 * 1024     # all files once unpacked
MAX_FILES = 2000
MAX_RATIO = 200                      # unpacked / packed per entry (zip bombs)
MAX_IMAGE = 2 * 1024 * 1024
MAX_DESC = 4000
ID_RE = re.compile(r'^[a-z0-9][a-z0-9-]{2,39}$')
VER_RE = re.compile(r'^\d+\.\d+\.\d+(-[0-9A-Za-z.]{1,20})?$')
REPO_RE = re.compile(r'^https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})/?$')
# Files a mod may hold, by its type. Anything else refuses the archive.
ALLOWED = {
    'settings': {'.txt', '.md', '.json', '.png', '.jpg', '.jpeg'},
    'dll': {'.dll', '.txt', '.md', '.json', '.png', '.jpg', '.jpeg', '.ini', '.toml', '.cfg'},
}
# Never inside a mod, whatever its type (code Windows runs by itself, scripts, shortcuts, installers).
FORBIDDEN = {'.exe', '.com', '.scr', '.bat', '.cmd', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.wsf',
             '.wsh', '.msi', '.msp', '.lnk', '.url', '.reg', '.hta', '.cpl', '.sys', '.drv', '.ocx', '.jar',
             '.py', '.pyw', '.sh', '.appx', '.msix', '.inf', '.pif', '.gadget'}
# A settings mod sets the layer's switches. Paths, places and loading switches are not a mod's to set.
SWITCH_RE = re.compile(r'^VICTORY_[A-Z0-9_]{1,60}$')
SWITCH_DENY = re.compile(r'(DIR|PATH|HOME|FILE|DLL|LOAD|MODS?|EXE|URL|LOG|DUMP|ADAPTER|STREAMLINE|HOT_AB|ICON)', re.I)
VALUE_RE = re.compile(r'^[A-Za-z0-9.,:_+\-]{0,200}$')


class Refused(Exception):
    """A check failed: the reason is shown to the author."""


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---- the archive ------------------------------------------------------------------------------------
def safe_name(name: str) -> bool:
    """A relative path inside the mod's own folder: no drive, no root, no '..', no device names."""
    if not name or '\\' in name or name.startswith('/') or ':' in name or '\x00' in name:
        return False
    parts = name.rstrip('/').split('/')
    for p in parts:
        if p in ('', '.', '..') or p.endswith(' ') or p.endswith('.'):
            return False
        if re.match(r'^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$', p, re.I):
            return False
    return True


def check_settings_text(text: str) -> list[tuple[str, str]]:
    pairs = []
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        m = re.match(r'^([^=\s]+)\s*=(.*)$', s)
        if not m:
            raise Refused(f'settings.txt line {n}: not NAME=value')
        k, v = m.group(1), m.group(2).strip()
        if not SWITCH_RE.match(k):
            raise Refused(f'settings.txt line {n}: {k} is not a VICTORY_ switch')
        if SWITCH_DENY.search(k):
            raise Refused(f'settings.txt line {n}: {k} names a path, a file or something loaded; a mod may not set it')
        if not VALUE_RE.match(v):
            raise Refused(f'settings.txt line {n}: the value of {k} holds characters a switch value may not have')
        pairs.append((k, v))
    if not pairs:
        raise Refused('settings.txt sets nothing')
    if len(pairs) > 200:
        raise Refused('settings.txt sets more than 200 switches')
    return pairs


def check_manifest(m: dict) -> dict:
    need = ['id', 'name', 'version', 'type', 'description']
    for k in need:
        if not isinstance(m.get(k), str) or not m[k].strip():
            raise Refused(f'mod.json: "{k}" is missing')
    if not ID_RE.match(m['id']):
        raise Refused('mod.json: "id" is 3-40 of a-z, 0-9 and -, starting with a letter or digit')
    if not VER_RE.match(m['version']):
        raise Refused('mod.json: "version" is MAJOR.MINOR.PATCH (e.g. 1.0.0)')
    if m['type'] not in ALLOWED:
        raise Refused('mod.json: "type" is "settings" or "dll"')
    if not 3 <= len(m['name']) <= 60:
        raise Refused('mod.json: "name" is 3 to 60 characters')
    if len(m['description']) > MAX_DESC:
        raise Refused(f'mod.json: "description" is at most {MAX_DESC} characters')
    deps = m.get('depends', [])
    if not isinstance(deps, list) or not all(isinstance(d, str) and ID_RE.match(d) for d in deps):
        raise Refused('mod.json: "depends" is a list of mod ids')
    if m['type'] == 'dll' and not (isinstance(m.get('source'), str) and REPO_RE.match(m['source'].rstrip('/') + '/')):
        raise Refused('mod.json: a dll mod names its public source repository in "source" (https://github.com/...)')
    return m


def pe_report(data: bytes) -> dict:
    """What a DLL is and what it asks Windows for. Facts for the moderator, never a verdict."""
    try:
        import pefile
    except ImportError:
        return {'error': 'pefile missing'}
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as e:  # not a PE at all
        raise Refused(f'a .dll that is not a Windows library ({e.__class__.__name__})')
    machine = pe.FILE_HEADER.Machine
    if machine != 0x8664:
        raise Refused('a .dll that is not 64-bit x64')
    if not pe.is_dll():
        raise Refused('a .dll that is a program, not a library')
    watch = {'CreateRemoteThread', 'WriteProcessMemory', 'VirtualAllocEx', 'OpenProcess', 'SetWindowsHookExA',
             'SetWindowsHookExW', 'URLDownloadToFileA', 'URLDownloadToFileW', 'InternetOpenA', 'InternetOpenW',
             'WinHttpOpen', 'WSAStartup', 'connect', 'ShellExecuteA', 'ShellExecuteW', 'CreateProcessA',
             'CreateProcessW', 'WinExec', 'RegSetValueExA', 'RegSetValueExW', 'CryptEncrypt', 'BCryptEncrypt',
             'DeleteFileA', 'DeleteFileW', 'MoveFileExA', 'MoveFileExW', 'AdjustTokenPrivileges'}
    seen = set()
    for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []) or []:
        for imp in entry.imports:
            if imp.name:
                n = imp.name.decode('latin-1')
                if n in watch:
                    seen.add(n)
    signed = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size > 0
    return {'x64': True, 'authenticode': signed, 'sensitive_imports': sorted(seen)}


def check_zip(data: bytes) -> dict:
    """Every check of the archive, in memory. Returns what the catalog keeps about it."""
    if len(data) > MAX_ZIP:
        raise Refused(f'the archive is over {MAX_ZIP // 2**20} MB')
    if data[:4] != b'PK\x03\x04':
        raise Refused('not a ZIP archive')
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        bad = z.testzip()
    except Exception as e:
        raise Refused(f'a damaged ZIP archive ({e.__class__.__name__})')
    if bad:
        raise Refused(f'a damaged entry in the archive: {bad}')
    infos = z.infolist()
    if len(infos) > MAX_FILES:
        raise Refused(f'more than {MAX_FILES} entries')
    total, names = 0, set()
    for i in infos:
        if not safe_name(i.filename):
            raise Refused(f'a path that leaves the mod folder or is not allowed: {i.filename!r}')
        low = i.filename.lower()
        if low in names:
            raise Refused(f'two entries with the same name: {i.filename!r}')
        names.add(low)
        if i.flag_bits & 0x1:
            raise Refused('an encrypted entry (nothing could be checked)')
        mode = (i.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            raise Refused(f'a link: {i.filename!r}')
        total += i.file_size
        if i.compress_size and i.file_size / max(i.compress_size, 1) > MAX_RATIO and i.file_size > 1024 * 1024:
            raise Refused(f'an entry compressed beyond reason (an archive bomb?): {i.filename!r}')
    if total > MAX_UNPACKED:
        raise Refused(f'over {MAX_UNPACKED // 2**20} MB once unpacked')
    if 'mod.json' not in names:
        raise Refused('no mod.json at the root of the archive')
    try:
        manifest = check_manifest(json.loads(z.read('mod.json').decode('utf-8-sig')))
    except Refused:
        raise
    except Exception as e:
        raise Refused(f'mod.json is not valid JSON ({e.__class__.__name__})')
    kind = manifest['type']
    files, dlls = [], {}
    for i in infos:
        if i.is_dir():
            continue
        ext = os.path.splitext(i.filename.lower())[1]
        if ext in FORBIDDEN:
            raise Refused(f'a file type a mod may not hold: {i.filename!r}')
        if ext not in ALLOWED[kind]:
            raise Refused(f'a file type a "{kind}" mod may not hold: {i.filename!r}')
        b = z.read(i)
        if b[:2] == b'MZ' and ext != '.dll':
            raise Refused(f'Windows code under another name: {i.filename!r}')
        if ext == '.dll':
            if not i.filename.lower().startswith('bin/') or i.filename.count('/') != 1:
                raise Refused(f'a dll outside bin/: {i.filename!r}')
            dlls[i.filename] = pe_report(b) | {'sha256': sha256(b), 'size': len(b)}
        files.append({'path': i.filename, 'size': len(b), 'sha256': sha256(b)})
    settings = []
    if kind == 'settings':
        if 'settings.txt' not in names:
            raise Refused('a "settings" mod has a settings.txt at its root')
        settings = check_settings_text(z.read('settings.txt').decode('utf-8-sig'))
    else:
        if not dlls:
            raise Refused('a "dll" mod has at least one bin/*.dll')
    return {'manifest': manifest, 'files': files, 'dlls': dlls, 'settings': settings,
            'size': len(data), 'unpacked': total, 'sha256': sha256(data)}


# ---- antivirus (free) -------------------------------------------------------------------------------
def clamav_scan(data: bytes) -> dict:
    """ClamAV over the archive (clamscan reads inside ZIPs). Unavailable: 'unavailable' (refuses later)."""
    exe = shutil.which('clamscan')
    if not exe:
        return {'engine': 'ClamAV', 'result': 'unavailable'}
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / 'mod.zip'
        p.write_bytes(data)
        r = subprocess.run([exe, '--no-summary', '--scan-archive=yes', '--alert-encrypted=yes', str(p)],
                           capture_output=True, text=True, timeout=600)
    if r.returncode == 0:
        return {'engine': 'ClamAV', 'result': 'clean', 'date': now()}
    if r.returncode == 1:
        return {'engine': 'ClamAV', 'result': 'detected', 'detail': r.stdout.strip()[-300:], 'date': now()}
    return {'engine': 'ClamAV', 'result': 'error', 'detail': (r.stderr or r.stdout).strip()[-300:]}


def vt_lookup(sha: str) -> dict:
    """VirusTotal by fingerprint only (free public API, nothing uploaded). Unknown is not clean."""
    key = os.environ.get('VT_API_KEY', '')
    if not key:
        return {'engine': 'VirusTotal (hash)', 'result': 'unavailable'}
    req = urllib.request.Request(f'https://www.virustotal.com/api/v3/files/{sha}', headers={'x-apikey': key})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            st = json.load(r)['data']['attributes']['last_analysis_stats']
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {'engine': 'VirusTotal (hash)', 'result': 'unknown', 'date': now()}
        return {'engine': 'VirusTotal (hash)', 'result': 'error', 'detail': f'HTTP {e.code}'}
    except Exception as e:
        return {'engine': 'VirusTotal (hash)', 'result': 'error', 'detail': e.__class__.__name__}
    bad = int(st.get('malicious', 0)) + int(st.get('suspicious', 0))
    return {'engine': 'VirusTotal (hash)', 'result': 'detected' if bad else 'known-clean',
            'malicious': st.get('malicious', 0), 'suspicious': st.get('suspicious', 0), 'date': now()}


def scan(data: bytes, info: dict) -> list[dict]:
    """The scans of an archive and of each DLL in it."""
    res = [clamav_scan(data), vt_lookup(info['sha256'])]
    for path, d in info['dlls'].items():
        v = vt_lookup(d['sha256'])
        v['file'] = path
        res.append(v)
    return res


def scan_verdict(results: list[dict]) -> str:
    """'detected' (a threat named), 'incomplete' (a scan could not run: fail closed) or 'passed'."""
    if any(r['result'] == 'detected' for r in results):
        return 'detected'
    clam = results[0]
    if clam['result'] != 'clean':
        return 'incomplete'
    return 'passed'


# ---- GitHub -----------------------------------------------------------------------------------------
def gh(url: str, accept: str = 'application/vnd.github+json', raw: bool = False):
    h = {'Accept': accept, 'User-Agent': 'kx-workshop', 'X-GitHub-Api-Version': '2022-11-28'}
    tok = os.environ.get('GITHUB_TOKEN')
    if tok and url.startswith('https://api.github.com/'):
        h['Authorization'] = f'Bearer {tok}'
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r:
        b = r.read(MAX_ZIP + 1)
    if len(b) > MAX_ZIP:
        raise Refused('a download over the size limit')
    return b if raw else json.loads(b)


def parse_ticket(body: str) -> dict:
    """The launcher writes the fields as a fenced JSON block (the web form as headings: both read)."""
    m = re.search(r'```json\s*(\{.*?\})\s*```', body or '', re.S)
    if m:
        return json.loads(m.group(1))
    fields, cur = {}, None
    for line in (body or '').splitlines():
        h = re.match(r'^###\s+(.+)$', line)
        if h:
            cur = h.group(1).strip().lower()
            fields[cur] = ''
        elif cur:
            fields[cur] += line + '\n'
    get = lambda k: fields.get(k, '').strip()
    return {'repo': get('repository'), 'name': get('name'), 'version': get('version'),
            'description': get('description'), 'image': get('image'), 'type': get('type').lower()}


def fetch_release(owner: str, repo: str, version: str):
    rel = gh(f'https://api.github.com/repos/{owner}/{repo}/releases/tags/v{version}')
    if rel.get('draft') or rel.get('prerelease'):
        raise Refused('the release is a draft or a pre-release')
    assets = [a for a in rel.get('assets', []) if a['name'].lower().endswith('.zip')]
    if len(assets) != 1:
        raise Refused('the release has one .zip asset (the mod), and only one')
    a = assets[0]
    if a['size'] > MAX_ZIP:
        raise Refused('the asset is over the size limit')
    data = gh(a['url'], accept='application/octet-stream', raw=True)
    return rel, a, data


def check_author(sender: dict, owner: str, repo_info: dict) -> None:
    if repo_info.get('private') or repo_info.get('visibility', 'public') != 'public':
        raise Refused('the repository is not public')
    if repo_info.get('fork'):
        raise Refused('a fork cannot be published (publish from your own repository)')
    if owner.lower() != sender['login'].lower():
        raise Refused('only the owner of the repository can publish it')
    user = gh(f"https://api.github.com/users/{sender['login']}")
    created = dt.datetime.fromisoformat(user['created_at'].replace('Z', '+00:00'))
    if (dt.datetime.now(dt.timezone.utc) - created).days < 30:
        raise Refused('the GitHub account is less than 30 days old')


def ban_status(user_id: int) -> dict:
    """Asks the private moderation service (worker/). Unreachable: publication refused (fail closed)."""
    url, secret = os.environ.get('KX_MOD_URL', ''), os.environ.get('KX_MOD_SECRET', '')
    if not url or not secret:
        if os.environ.get('KX_LOCAL_TEST') == '1':
            return {'banned': False, 'strikes': 0}
        raise Refused('the moderation service is not configured: nothing is published')
    req = urllib.request.Request(f'{url.rstrip("/")}/internal/status/{int(user_id)}',
                                 headers={'Authorization': f'Bearer {secret}', 'User-Agent': 'kx-workshop'})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except Exception as e:
        raise Refused(f'the moderation service did not answer ({e.__class__.__name__}): try again later')


def report_event(user_id: int, kind: str, detail: str) -> dict | None:
    """An automatic detection is recorded for the moderators; it is not a sanction (false positives)."""
    url, secret = os.environ.get('KX_MOD_URL', ''), os.environ.get('KX_MOD_SECRET', '')
    if not url or not secret:
        return None
    body = json.dumps({'user_id': int(user_id), 'kind': kind, 'detail': detail[:500]}).encode()
    req = urllib.request.Request(f'{url.rstrip("/")}/internal/event', data=body, method='POST',
                                 headers={'Authorization': f'Bearer {secret}', 'Content-Type': 'application/json',
                                          'User-Agent': 'kx-workshop'})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


# ---- submissions ------------------------------------------------------------------------------------
def entry_path(kind: str, mod_id: str) -> Path:
    return ROOT / kind / f'{mod_id}.json'


def load_entry(mod_id: str) -> dict | None:
    p = entry_path('mods', mod_id)
    return json.loads(p.read_text('utf-8')) if p.exists() else None


def evaluate(ticket: dict, sender: dict, fetch=None) -> dict:
    """The whole decision for one ticket. `fetch` is replaced in tests (no network)."""
    m = REPO_RE.match((ticket.get('repo') or '').strip().rstrip('/') + '/')
    if not m:
        raise Refused('the repository link is https://github.com/<owner>/<repository>')
    owner, repo = m.group(1), m.group(2).removesuffix('.git')
    version = (ticket.get('version') or '').strip().lstrip('v')
    if not VER_RE.match(version):
        raise Refused('the version is MAJOR.MINOR.PATCH (e.g. 1.0.0)')
    name, desc = (ticket.get('name') or '').strip(), (ticket.get('description') or '').strip()
    if not 3 <= len(name) <= 60:
        raise Refused('the name is 3 to 60 characters and says what the mod does')
    if not 20 <= len(desc) <= MAX_DESC:
        raise Refused('the description says precisely what the mod does (20 characters at least)')
    image = (ticket.get('image') or '').strip().lstrip('/')
    if not image or not safe_name(image) or os.path.splitext(image.lower())[1] not in ('.png', '.jpg', '.jpeg'):
        raise Refused('an image of the mod in the game is required: its path in the repository (.png or .jpg)')
    ban = ban_status(sender['id'])
    if ban.get('banned'):
        raise Refused('this account may not publish on the Workshop (see the launcher for the reason and appeal)')
    fetch = fetch or default_fetch
    repo_info, rel, asset, data, img = fetch(owner, repo, version, image, sender)
    info = check_zip(data)
    man = info['manifest']
    if man['version'] != version:
        raise Refused(f'mod.json says version {man["version"]}, the ticket says {version}')
    if ticket.get('type') and ticket['type'] != man['type']:
        raise Refused('the type in the ticket is not the one in mod.json')
    existing = load_entry(man['id']) or (json.loads(entry_path('pending', man['id']).read_text('utf-8'))
                                         if entry_path('pending', man['id']).exists() else None)
    if existing and existing['author_id'] != sender['id']:
        raise Refused(f'the id "{man["id"]}" belongs to another author')
    if existing and any(v['version'] == version for v in existing['versions']):
        raise Refused(f'version {version} is already in the Workshop: publish a new version')
    size = image_size(img) if len(img) <= MAX_IMAGE else None
    if not size:
        raise Refused('the image is not a PNG or JPEG of at most 2 MB')
    if not (320 <= size[0] <= 4096 and 180 <= size[1] <= 4096):
        raise Refused(f'the image is {size[0]}x{size[1]}: between 320x180 and 4096x4096 please (a picture of the mod in the game)')
    results = scan(data, info)
    verdict = scan_verdict(results)
    if verdict == 'detected':
        return {'decision': 'refused-threat', 'reason': 'an antivirus named a threat in the archive',
                'scans': results, 'mod': man['id']}
    if verdict == 'incomplete':
        return {'decision': 'refused-incomplete',
                'reason': 'the antivirus check could not be completed: nothing is published; try again later',
                'scans': results, 'mod': man['id']}
    version_entry = {'version': version, 'date': rel.get('published_at') or now(), 'url': asset['browser_download_url'],
                     'sha256': info['sha256'], 'size': info['size'], 'unpacked': info['unpacked'],
                     'files': info['files'], 'settings': info['settings'], 'dlls': info['dlls'],
                     'engine_min': man.get('engine_min', ''), 'game_compat': man.get('game_compat', ''),
                     'depends': man.get('depends', []), 'scans': results, 'checked': now()}
    entry = existing or {'id': man['id'], 'author': sender['login'], 'author_id': sender['id'],
                         'repo': f'https://github.com/{owner}/{repo}', 'created': now(), 'versions': []}
    entry.update({'name': name, 'description': desc, 'type': man['type'], 'source': man.get('source', ''),
                  'image_sha256': sha256(img), 'image_path': image, 'updated': now()})
    entry['versions'] = [version_entry] + [v for v in entry['versions'] if v['version'] != version]
    native = man['type'] == 'dll'
    entry['review'] = 'pending' if native else 'automatic'
    return {'decision': 'pending-review' if native else 'published', 'mod': man['id'], 'entry': entry,
            'image': img, 'scans': results}


def image_size(b):
    """(width, height) of a real PNG or JPEG, else None (the header alone is not enough)."""
    import struct
    if b[:8] == b'\x89PNG\r\n\x1a\n' and len(b) > 33 and b[12:16] == b'IHDR':
        return struct.unpack('>II', b[16:24])
    if b[:3] == b'\xff\xd8\xff':
        i = 2
        while i + 9 < len(b):
            if b[i] != 0xFF:
                return None
            m, n = b[i + 1], struct.unpack('>H', b[i + 2:i + 4])[0]
            if m in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                h, w = struct.unpack('>HH', b[i + 5:i + 9])
                return (w, h)
            i += 2 + n
    return None


def default_fetch(owner, repo, version, image, sender):
    repo_info = gh(f'https://api.github.com/repos/{owner}/{repo}')
    check_author(sender, owner, repo_info)
    rel, asset, data = fetch_release(owner, repo, version)
    img = gh(f'https://api.github.com/repos/{owner}/{repo}/contents/{image}?ref=v{version}',
             accept='application/vnd.github.raw', raw=True)
    return repo_info, rel, asset, data, img


def save(result: dict) -> None:
    entry, mod_id = result['entry'], result['mod']
    (ROOT / 'images').mkdir(exist_ok=True)
    (ROOT / 'images' / f'{mod_id}.img').write_bytes(result['image'])
    target = 'pending' if result['decision'] == 'pending-review' else 'mods'
    (ROOT / target).mkdir(exist_ok=True)
    entry_path(target, mod_id).write_text(json.dumps(entry, indent=1, ensure_ascii=False) + '\n', 'utf-8')


def cmd_submission(a) -> int:
    ev = json.loads(Path(a.event).read_text('utf-8'))
    issue, sender = ev['issue'], ev['sender']
    out = {'issue': issue['number']}
    try:
        result = evaluate(parse_ticket(issue.get('body', '')), {'login': sender['login'], 'id': sender['id']})
        if result['decision'] in ('published', 'pending-review'):
            save(result)
        if result['decision'] == 'refused-threat':
            out['event'] = report_event(sender['id'], 'threat', json.dumps(result['scans'])[:500])
        out |= {k: v for k, v in result.items() if k in ('decision', 'reason', 'mod', 'scans')}
    except Refused as e:
        out |= {'decision': 'refused', 'reason': str(e)}
    except urllib.error.HTTPError as e:
        out |= {'decision': 'refused', 'reason': f'GitHub answered {e.code} (repository, release or image not found?)'}
    print(json.dumps(out, ensure_ascii=False))
    return 0


def cmd_approve(a) -> int:
    p = entry_path('pending', a.id)
    if not p.exists():
        print(f'no pending/{a.id}.json'); return 1
    e = json.loads(p.read_text('utf-8'))
    e['review'] = 'moderator'
    e['reviewed'] = now()
    entry_path('mods', a.id).write_text(json.dumps(e, indent=1, ensure_ascii=False) + '\n', 'utf-8')
    p.unlink()
    print(json.dumps({'decision': 'published', 'mod': a.id}))
    return 0


def cmd_refresh(a) -> int:
    """A newer release of a published mod goes through every check again (a DLL back to review)."""
    report = []
    for p in sorted((ROOT / 'mods').glob('*.json')):
        e = json.loads(p.read_text('utf-8'))
        owner, repo = REPO_RE.match(e['repo'] + '/').groups()
        try:
            rel = gh(f'https://api.github.com/repos/{owner}/{repo}/releases/latest')
        except Exception as ex:
            report.append({'mod': e['id'], 'error': str(ex)}); continue
        ver = rel['tag_name'].lstrip('v')
        if not VER_RE.match(ver) or any(v['version'] == ver for v in e['versions']):
            continue
        ticket = {'repo': e['repo'], 'name': e['name'], 'description': e['description'], 'version': ver,
                  'image': e.get('image_path', 'preview.png'), 'type': e['type']}
        try:
            r = evaluate(ticket, {'login': e['author'], 'id': e['author_id']})
            if r['decision'] in ('published', 'pending-review'):
                save(r)  # a DLL's new version waits in pending/; the published one stays as it is
            report.append({'mod': e['id'], 'version': ver, 'decision': r['decision']})
        except Refused as ex:
            report.append({'mod': e['id'], 'version': ver, 'decision': 'refused', 'reason': str(ex)})
    print(json.dumps(report, ensure_ascii=False))
    return 0


# ---- the catalog ------------------------------------------------------------------------------------
def load_key(path: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    txt = Path(path).read_text('utf-8-sig') if path and Path(path).exists() else os.environ.get('KX_WS_KEY', '')
    if not txt:
        return None
    if '<RSAKeyValue>' in txt:  # .NET XML key (outils\launcher-dist\new-key.ps1)
        g = lambda t: int.from_bytes(base64.b64decode(re.search(f'<{t}>(.*?)</{t}>', txt, re.S).group(1)), 'big')
        pub = rsa.RSAPublicNumbers(g('Exponent'), g('Modulus'))
        return rsa.RSAPrivateNumbers(g('P'), g('Q'), g('D'), g('DP'), g('DQ'), g('InverseQ'), pub).private_key()
    return serialization.load_pem_private_key(txt.encode(), password=None)


def sign(key, data: bytes) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    return base64.b64encode(key.sign(data, padding.PKCS1v15(), hashes.SHA256())).decode()


def public_entry(e: dict) -> dict:
    """What players see: no account number, no moderation notes."""
    keep = ('id', 'name', 'description', 'author', 'repo', 'type', 'source', 'created', 'updated', 'review',
            'reviewed', 'image_sha256')
    out = {k: e[k] for k in keep if k in e}
    out['image'] = f'images/{e["id"]}{img_ext(e)}'
    out['versions'] = [{k: v[k] for k in ('version', 'date', 'url', 'sha256', 'size', 'unpacked', 'settings',
                                          'engine_min', 'game_compat', 'depends', 'checked', 'scans') if k in v}
                       for v in e['versions']]
    return out


def img_ext(e: dict) -> str:
    p = ROOT / 'images' / f'{e["id"]}.img'
    return '.png' if p.exists() and p.read_bytes()[:4] == b'\x89PNG' else '.jpg'


def cmd_build(a) -> int:
    out = Path(a.out)
    (out / 'images').mkdir(parents=True, exist_ok=True)
    mods = [json.loads(p.read_text('utf-8')) for p in sorted((ROOT / 'mods').glob('*.json'))]
    revoked = json.loads((ROOT / 'revoked.json').read_text('utf-8')) if (ROOT / 'revoked.json').exists() else []
    gone = {r['id'] for r in revoked if not r.get('version')}
    mods = [m for m in mods if m['id'] not in gone]
    for m in mods:
        src = ROOT / 'images' / f'{m["id"]}.img'
        if src.exists():
            shutil.copyfile(src, out / 'images' / f'{m["id"]}{img_ext(m)}')
    cat = {'format': FORMAT, 'generated': now(), 'mods': [public_entry(m) for m in mods], 'revoked': revoked}
    data = json.dumps(cat, ensure_ascii=False, indent=1).encode('utf-8')
    (out / 'catalog.json').write_bytes(data)
    key = load_key(a.key)
    if not key:
        print('no signing key (KX_WS_KEY): catalog.json is not signed', file=sys.stderr)
        return 1
    (out / 'catalog.json.sig').write_text(sign(key, data), 'ascii')
    (out / '.nojekyll').write_text('')
    print(f'catalog: {len(mods)} mods, {len(revoked)} revoked, {len(data)} bytes, signed')
    return 0


def cmd_check_zip(a) -> int:
    try:
        info = check_zip(Path(a.zip).read_bytes())
        print(json.dumps({'ok': True, 'id': info['manifest']['id'], 'type': info['manifest']['type'],
                          'files': len(info['files']), 'dlls': info['dlls']}, indent=1))
        return 0
    except Refused as e:
        print(json.dumps({'ok': False, 'reason': str(e)}))
        return 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest='cmd', required=True)
    p = sp.add_parser('check-zip'); p.add_argument('zip'); p.set_defaults(f=cmd_check_zip)
    p = sp.add_parser('submission'); p.add_argument('--event', required=True); p.set_defaults(f=cmd_submission)
    p = sp.add_parser('approve'); p.add_argument('--id', required=True); p.set_defaults(f=cmd_approve)
    p = sp.add_parser('refresh'); p.set_defaults(f=cmd_refresh)
    p = sp.add_parser('build'); p.add_argument('--out', required=True); p.add_argument('--key', default='')
    p.set_defaults(f=cmd_build)
    a = ap.parse_args(argv)
    return a.f(a)


if __name__ == '__main__':
    sys.exit(main())
