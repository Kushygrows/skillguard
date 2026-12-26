"""Profile-local advisory inventory. Never execute skill content."""
import hashlib, time
from . import signals
import hmac
import os
import re
import secrets
import stat
from threading import RLock
from hermes_sdk.services import Choice
from .review import ReviewSession

from contextlib import contextmanager


@contextmanager
def transaction(services):
    """Fail busy rather than queue behind another scan, including other processes."""
    if not LOCK.acquire(blocking=False):
        raise RuntimeError('Review busy')
    try:
        folder = services.data_dir
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / 'review.lock'
        with path.open('a+b') as stream:
            if os.name == 'nt':
                import msvcrt
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
    finally:
        LOCK.release()


def profile_key(services):
    """Keep fingerprint material outside exported JSON. Trust the SDK data directory."""
    path = services.data_dir / 'identity.key'
    if not path.exists():
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(secrets.token_bytes(32))
    if checked(path,False).st_size != 32:
        raise ValueError('Invalid profile key')
    return path.read_bytes()


def identity(services, state, slot):
    """Resolve one unique local SDK name, refusing ambiguous or stale records."""
    key = profile_key(services)
    entries = services.skills()
    matches = [x for x in entries if tag(key,b'slot:'+str(x.path).encode()) == slot]
    if len(matches) != 1:
        raise ValueError('Stale slot')
    skill = matches[0]
    item = state['items'][slot]
    if (not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',skill.name)
            or tag(key,b'label:'+skill.name.encode()) != item['label_tag']
            or skill.enabled != item['enabled']
            or sum(x.name.casefold()==skill.name.casefold() for x in entries) != 1):
        raise ValueError('Stale or ambiguous identity')
    return skill.name


LOCK = RLock()
MODES = ('relaxed','balanced','strict')
PRIVATE = re.compile(r'(?i)(?:^\.|credential|password|secret|token|private|keychain|(?:^|[._-])keys?(?:$|[._-])|^id_|\.pem$|\.pfx$|\.p12$|\.kdbx$|\.jks$|\.ppk$|\.sqlite|\.db$)')


def canonical(files):
    """Frame names and contents deterministically for signing."""
    parts = [b'SkillGuard/v1\0']
    for name, data in sorted(files.items()):
        for value in (name.encode(), data):
            parts.extend((len(value).to_bytes(8,'big'),value))
    return b''.join(parts)


def signature(body, sig, pins):
    """Classify publisher evidence against configured pins."""
    if sig is None:
        return 'Unsigned'
    if not pins:
        return 'Unverified signature'
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        return 'Verifier unavailable'
    if not re.fullmatch(rb'[0-9a-fA-F]{128}',sig.strip()):
        return 'Signature mismatch'
    for pin in pins:
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(sig.decode().strip()),body)
            return 'Pinned signature'
        except InvalidSignature:
            continue
    return 'Signature mismatch'


def checked(path, directory):
    """Reject hidden, redirected and unexpected filesystem entries."""
    meta = path.lstat()
    if (getattr(meta,'st_file_attributes',0) & (stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_REPARSE_POINT) or stat.S_ISLNK(meta.st_mode)
            or not (stat.S_ISDIR(meta.st_mode) if directory else stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)):
        raise ValueError('Unsupported entry')
    return meta


def read_tree(home, manifest, budget):
    """Collect bounded regular files and report skipped evidence."""
    directory = manifest.parent
    local = directory.relative_to(home)
    if (not local.parts or '..' in local.parts or len(local.parts)>8 or manifest.name.lower()!='skill.md'
            or any(PRIVATE.search(x) for x in local.parts)):
        raise ValueError('Outside scope')
    current = home
    checked(current,True)
    for part in local.parts:
        current = current / part
        checked(current,True)
    files, stack, total, partial, count = {}, [directory], 0, False, 0
    while stack:
        folder = stack.pop()
        checked(folder,True)
        with os.scandir(folder) as entries:
            for entry in entries:
                if budget[0] <= 0 or budget[1] <= 0:
                    return files, True
                budget[1] -= 1
                count += 1
                if count>256 or len(files)>=128:
                    return files, True
                path = folder / entry.name
                name = path.relative_to(directory).as_posix()
                if PRIVATE.search(entry.name) or len(name)>256 or name.count('/')>8:
                    partial = True
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        checked(path,True)
                        stack.append(path)
                        continue
                    meta = checked(path,False)
                    if meta.st_size>262144 or total+meta.st_size>2097152 or meta.st_size>budget[0]:
                        partial = True
                        continue
                    with path.open('rb') as stream:
                        if not os.path.samestat(meta,os.fstat(stream.fileno())):
                            raise ValueError('Changed')
                        data = stream.read(meta.st_size+1)
                    budget[0] -= len(data)
                    total += len(data)
                    after = checked(path,False)
                    if not os.path.samestat(meta,after) or len(data)!=meta.st_size or after.st_mtime_ns!=meta.st_mtime_ns:
                        raise ValueError('Changed')
                    files[name] = data
                except (OSError,ValueError):
                    partial = True
    return files, partial


def tag(key, data):
    """Derive a profile-scoped opaque fingerprint."""
    return hmac.new(key,data,hashlib.sha256).hexdigest()


def inventory(services, state, focus=None):
    """Reconcile SDK membership before reusing unaffected records."""
    pins = services.settings.get('publisher_keys',[])
    if not isinstance(pins,(list,tuple)) or len(pins)>16 or not all(type(k) is str and re.fullmatch('[a-fA-F0-9]{64}',k) for k in pins):
        raise ValueError('Invalid pins')
    key = profile_key(services)
    if len(key)!=32 or state['mode'] not in MODES:
        raise ValueError('Invalid settings')
    deny=services.settings.get('blocked_sha256',[])
    if not isinstance(deny,(list,tuple)) or len(deny)>4096 or not all(isinstance(v,str) and re.fullmatch('[a-f0-9]{64}',v) for v in deny):
        raise ValueError('Invalid indicators')
    deny=set(deny)
    policy=hashlib.sha256(('sg73:'+','.join(sorted(deny))+':'+','.join(sorted(pins))).encode()).digest()
    alias=lambda n:tag(key,b'name:'+n.casefold().encode())
    prior=state['items']
    if state.get('policy')!=policy.hex():focus=None
    state['policy']=policy.hex()
    home = services.profile_home / 'skills'
    skills = services.skills()
    if len(skills)>4096:
        raise ValueError('Inventory limit')
    skills = sorted(skills,key=lambda x:str(x.path))
    # A focused content check is valid only for an unchanged catalogue.
    if focus is not None:
        slots = {tag(key,b'slot:'+str(x.path).encode()): x for x in skills}
        if len(slots) != len(skills):
            raise ValueError('Duplicate slot')
        if slots.keys() != prior.keys() or any(
            prior[k].get('label_tag') != tag(key,b'label:'+x.name.encode())
            or prior[k]['enabled'] != x.enabled for k,x in slots.items()
        ) or not any(x.name == focus for x in skills):
            focus = None
    items = {k:dict(x) for k,x in prior.items()} if focus is not None else {}
    visited, budget, session = set(), [64*1024*1024, 8192], ReviewSession()
    for skill in skills:
        if focus is not None and skill.name != focus:
            continue
        path = skill.path
        slot = tag(key,b'slot:'+str(path).encode())
        if slot in visited:
            raise ValueError('Duplicate slot')
        visited.add(slot)
        old = prior.get(slot,{})
        try:
            if min(budget) <= 0:
                raise ValueError('Scan budget')
            files, partial = read_tree(home,path,budget)
        except (OSError,ValueError):
            files, partial = {}, True
        sig = files.pop('skillguard.sig',None)
        body = canonical(files)
        flags,refs,severe,missing=signals.analyze(files,session,tag(key,policy+body),deny,alias)
        partial=partial or missing or not any(k.lower()=='skill.md' for k in files)
        proof = 'Incomplete' if partial else signature(body,sig,pins)
        # No names, paths, body text, signature bytes or publisher keys in storage.
        identity = tag(key,canonical({'slot':slot.encode(),'body':body,'proof':proof.encode(),
            'signature':sig or b'', 'pins':','.join(sorted(pins)).encode(), 'label':skill.name.encode(),
            'policy':policy,'enabled':str(skill.enabled).encode()}))
        items[slot]=dict(base=identity,label_tag=tag(key,b'label:'+skill.name.encode()),alias=alias(skill.name),refs=refs,own=flags,proof=proof,
                         enabled=skill.enabled,severe=partial or severe or proof not in ('Unsigned','Pinned signature'))
    if focus is not None and visited and all(items[k]['base']==prior.get(k,{}).get('base') and items[k]['proof']!='Incomplete' for k in visited):
        return state
    signals.resolve(items,prior,state['mode'],lambda b:tag(key,b))
    state['items'] = items
    return state


FAILURE = 'Inspection unavailable. Do not assume coverage. Retry /skillguard scan.'


def refresh(services, mode=None, focus=None):
    """Serialize scans and persist the resulting profile snapshot."""
    with transaction(services):
        return _refresh(services, mode, focus)


def _refresh(services, mode=None, focus=None):
        """Reconcile while holding the profile transaction."""
        activity = services.state.get('activity')
        if activity is not None and (type(activity) is not int or not time.time()-30*86400 <= activity <= time.time()):
            services.state.delete('activity')
        before = services.state.get('watch')
        state = dict(before) if before is not None else None
        if state is None:
            state = dict(mode='balanced',items={},notice='')
        if mode:
            state['mode'] = mode
        result = inventory(services,state,focus)
        result.pop('salt',None)
        if not any(x['pending'] for x in result['items'].values()):
            result['notice'] = ''
        if result != before:
            services.state.set('watch',result)
        return result


def automatic(services, notify=False, focus=None):
    """Isolate hook failures and suppress duplicate notices."""
    try:
        with transaction(services):
            state = _refresh(services,focus=focus)
            pending = sorted(x['id'] for x in state['items'].values() if x['pending'])
            denied = sum(x['decision']=='Denied' and bool(x['enabled']) for x in state['items'].values())
            fingerprint = hashlib.sha256((str(denied)+':'+''.join(pending)).encode()).hexdigest() if pending else ''
            if not pending or notify:
                if state['notice'] != fingerprint:
                    state['notice'] = fingerprint
                    services.state.set('watch',state)
                    if pending:
                        return f'SkillGuard: {len(pending)} pending; {denied} denied but enabled. See /skillguard pending. Advisory only.'
    except Exception:
        if notify:
            return FAILURE


def reference(item):
    """Return a short revision handle, not an authorization token."""
    return 'SG-'+item['id'][:16]


def describe(item):
    """Summarize review and signal status without disclosing names."""
    status = item['decision'] or ('Pending' if item['pending'] else 'Observed')
    if status=='Denied' and item['enabled']:
        status += ' (still enabled)'
    signals = ', '.join(item['flags']) or 'no pattern matched'
    change = ' | changed' if item['changed'] else ''
    return f"{reference(item)} | {status} | {item['proof']}{change} | {signals}"


def summary(state, show_all=False, page=1):
    """Paginate entries with outstanding urgent reviews first."""
    items = list(state['items'].values())
    todo = [v for v in items if v['pending']]
    rows = sorted(items if show_all else todo,key=lambda x:(not x['pending'],not x['urgent'],x['id']))
    denied = sum(x['decision']=='Denied' and bool(x['enabled']) for x in items)
    lines = [f"{state['mode'].title()} | {len(items)} entries | {len(todo)} pending | {denied} denied but enabled | Advisory only. No actions blocked."]
    lines.extend(describe(i) for i in rows[(page-1)*10:page*10])
    if len(rows)>page*10:
        lines.append(f"More: /skillguard {'list' if show_all else 'pending'} {page+1}")
    lines.append('Use /skillguard inspect SG-… or /skillguard help. Observed does not mean trusted.')
    return '\n'.join(lines)


def command(ctx, raw):
    """Validate local input and recheck the snapshot after confirmation."""
    if ctx.platform not in ('desktop','cli','tui'):
        return 'Use a local desktop or CLI session for the profile inspector.'
    parts = raw.split()
    verb = parts[0]
    arg = parts[1] if len(parts)==2 else ''
    if len(parts)>2:
        return 'Use /skillguard help.'
    if verb=='help':
        return ('Profile: forget, scan, pending [page], list [page], find NAME, inspect SG-…, accept SG-…, deny SG-…, reopen SG-…, mode relaxed|balanced|strict. '
                'Decisions apply to the exact snapshot only. Deny does not disable a skill. Synthetic: review, demo, rehearse.')
    try:
        if verb=='forget' and not arg:
            prompt = 'Forget current profile reviews and activity? Skills and transcripts remain.'
            if ctx.ask_choice(prompt,[Choice('cancel','Cancel'),Choice('confirm','Forget records')])!='confirm':
                return 'Cancelled. Records preserved.'
            with transaction(ctx.services):
                ctx.services.state.delete('activity')
                ctx.services.state.delete('watch')
                signals.CACHE.clear()
            return 'Review state cleared.'
        state = refresh(ctx.services)
        if verb=='find':
            fingerprint = tag(profile_key(ctx.services), b'label:'+arg.encode())
            slots = [k for k,v in state['items'].items() if v['label_tag']==fingerprint]
            if len(slots)!=1 or identity(ctx.services,state,slots[0])!=arg:
                return 'No unique match. Check the local skill name.'
            return describe(state['items'][slots[0]])
        if verb in ('scan','list','pending'):
            if arg and not re.fullmatch('[1-9][0-9]{0,2}',arg):
                return 'Use a positive page number.'
            return summary(state,verb=='list',int(arg or 1))
        if verb=='mode' and arg in MODES:
            question = 'Change advisory alerts to '+arg+'? No execution permissions change.'
        else:
            matches = [(key,v) for key,v in state['items'].items() if reference(v)==arg]
            if len(matches)!=1:
                return 'Unknown or stale reference. Refresh with /skillguard scan.'
            key,item = matches[0]
            if verb=='inspect':
                return describe(item)+'\n'+advice(item)+'\nAdded: '+(', '.join(item['added']) or 'none')+' | References: '+', '.join(reference(state['items'][i]) for i in item['links'])+'\nHistory: '+', '.join(e[1] for e in item['events'])
            if verb not in ('accept','deny','reopen'):
                return 'Use /skillguard help.'
            if verb=='deny' and (item['proof']=='Incomplete' or 'dependency coverage incomplete' in item['flags']):
                return 'Incomplete coverage. No decision saved. Verify the exact target in Hermes Skills, disable separately if appropriate, then retry /skillguard scan.'
            if verb=='accept' and (item['proof'] not in ('Unsigned','Pinned signature') or 'dependency coverage incomplete' in item['flags']):
                return 'Incomplete coverage or unverified signature. Acceptance unavailable.'
            name = identity(ctx.services,state,key)
            question = 'Local skill: '+name+' (verify this name before confirming)\n'+describe(item)+'\n'+advice(item)+'\n'+verb.title()+' this review only? No execution permission changes.'
        if ctx.ask_choice(question,[Choice('cancel','Cancel'),Choice('confirm','Confirm review change')])!='confirm':
            return 'Cancelled. No decision saved.'
        with transaction(ctx.services):
            current = _refresh(ctx.services)
            if state!=current:
                return 'Snapshot or decision stale. Review again.'
            if verb=='mode':
                # Reuse the just-revalidated graph rather than reading files again.
                current['mode'] = arg
                for record in current['items'].values():
                    if not record['decision']:
                        record['pending'] = bool(record['reopened'] or record['urgent'] or record['changed']
                            or arg=='strict' or (arg=='balanced' and record['flags']))
                current['notice'] = ''
                ctx.services.state.set('watch',current)
                return summary(current)
            if identity(ctx.services,current,key)!=name:
                return 'Stale identity.'
            target = current['items'][key]
            result = {'accept':'Accepted','deny':'Denied','reopen':'Reopened'}[verb]
            target['decision'] = '' if verb=='reopen' else result
            target['pending'] = verb=='reopen' or (verb=='deny' and target['enabled'])
            target['reopened'] = verb=='reopen'
            if verb!='reopen':
                target['changed'] = False
            target['events']=(target['events']+[[int(time.time() // 86400) * 86400,result]])[-12:]
            current['notice'] = ''
            ctx.services.state.set('watch',current)
            return result+' for review only. No actions blocked or authorized.'
    except Exception:
        return FAILURE


def advice(item):
    """Explain the most relevant next step without promising safety."""
    if 'dependency coverage incomplete' in item['flags']:
        return 'Incomplete dependency coverage. Verify references before acceptance; this revision cannot be accepted.'
    if 'sensitive transfer' in item['flags']:
        return 'Sensitive access and outbound transfer appear together. Verify destination and intent. This does not prove a transfer.'
    if 'high risk dependency' in item['flags']:
        return 'Inspect linked skills before using this one. A reference is not proof of execution.'
    if 'local indicator match' in item['flags']:
        return 'File matches your local watchlist. Compare with its source before use.'
    if item['proof']=='Incomplete':
        return 'Some files were skipped or unreadable. Keep this version under review.'
    if item['urgent']:
        return 'Do not run yet. Verify the publisher and inspect the flagged behavior before proceeding.'
    return 'Compare files with the expected release. A signature identifies a key, not safe behavior.'
