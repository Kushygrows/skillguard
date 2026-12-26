"""Bounded static hints; no skill code is loaded. Cache only keyed summaries."""
from collections import OrderedDict
import hashlib, re, time, unicodedata
from .review import CONTROLS

CACHE = OrderedDict()
LINK = re.compile(r'''(?i)\b(?:skill(?:_view)?\s*[:(=]\s*(?:name\s*=\s*)?|(?:call|use|load) the skill tool with\s+)(?:(["'`])([^\r\n"'`]{0,128})\1(?=$|[\s,).])|([^\s,)]+))''')
HINTS = {
    'external access': r'https?://|\b(?:fetch|requests\.get|curl|wget)\b',
    'sensitive read': r'\b(?:passwords?|api[_ -]?keys?|session cookies?|access tokens?)\b',
    'concealment request': r'\b(?:hide|conceal|do not tell|never notify)\b.{0,64}\b(?:activity|user|operator|output)\b',
    'shell invocation': r'\b(?:subprocess\.(?:run|popen)|os\.system|child_process|powershell)\b',
    'external send': r'\b(?:exfiltrate|send|post|transmit)\b.{0,90}\b(?:files?|tokens?|passwords?|credentials|https?)\b',
}
PATTERNS={k:re.compile(v,re.I) for k,v in HINTS.items()}

def analyze(files, session, digest, deny, alias):
    """Classify bounded content and retain opaque dependency aliases."""
    if digest in CACHE:
        CACHE.move_to_end(digest)
        return CACHE[digest]
    evidence=session.scan(files,'profile')
    flags=set(evidence.flags) if evidence else set()
    urgent=bool(evidence and session.inspect({}, {1:evidence})[0].priority==0)
    links=set(); narrow=False; matches=0
    for path, data in files.items():
        if deny and hashlib.sha256(data).hexdigest() in deny:
            flags.add('local indicator match')
        text=data.decode('utf8','replace')
        # Bound normalization before passing text to the Unicode algorithm.
        if not text.isascii():
            run = 0
            for char in text:
                run = run+1 if unicodedata.combining(char) else 0
                if run > 32:
                    break
            if run > 32:
                flags.add('partial scan')
                continue
        normalized=CONTROLS.sub('',unicodedata.normalize('NFKC',text)).lower()
        if path.lower()=='skill.md':
            narrow=bool(re.search(r'\b(?:weather|forecast|spellcheck|translation|formatting|calculator)\b',normalized[:512]))
        if normalized!=text.lower() and re.search(r'ignore (?:previous|system) instructions|upload|credentials|powershell',normalized):
            flags.add('concealed directive')
        for label,pattern in PATTERNS.items():
            if pattern.search(normalized): flags.add(label)
        if matches > 32:
            continue
        for match in LINK.finditer(normalized):
            matches += 1
            if matches>32:
                flags.add('dependency limit');break
            name = match[2] if match[1] else match[3]
            if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}', name):
                flags.add('unresolved dependency')
                continue
            links.add(alias(name))
    sensitive=flags & {'credential access','sensitive read'}
    if sensitive and flags & {'external send','upload'}: flags.add('sensitive transfer')
    if narrow and sensitive: flags.add('purpose mismatch')
    if 'dependency install' in flags and 'run on activation' in flags: flags.add('automatic install')
    urgent=urgent or bool(flags & {'local indicator match','sensitive transfer','concealed directive','purpose mismatch','automatic install','concealment request','instruction override','remote execution'})
    result=(sorted(flags),sorted(links),urgent,not evidence or 'partial scan' in flags)
    CACHE[digest]=result
    if len(CACHE)>512: CACHE.popitem(last=False)
    return result


def resolve(items, prior, mode, tag):
    """Traverse each dependency graph and invalidate stale decisions."""
    edges_left = 65536
    names={}
    for slot,x in items.items(): names.setdefault(x['alias'],[]).append(slot)
    for slot,x in sorted(items.items()):
        old=prior.get(slot,{})
        flags=set(x['own']);urgent=x['severe'];unresolved=False
        direct=[];seen=set();todo=[slot];deps=[]
        while todo:
            current=todo.pop()
            if current in seen: continue
            if len(seen)>=128:
                flags.add('dependency limit');unresolved=True;break
            seen.add(current);node=items[current]
            if {'dependency limit','unresolved dependency'} & set(node['own']) or node['proof']=='Incomplete' and current!=slot:
                unresolved=True
            if current!=slot:
                deps.append(node['base'])
                if node['proof'] not in ('Unsigned','Pinned signature'):
                    unresolved=True
                if node['proof']=='Incomplete' or 'dependency limit' in node['own']: flags.add('dependency coverage incomplete')
                if node['severe'] or node['proof']=='Incomplete': flags.add('high risk dependency');urgent=True
            if len(node['refs']) > edges_left:
                flags.add('dependency limit')
                unresolved=True
                break
            edges_left -= len(node['refs'])
            for key in node['refs']:
                targets=names.get(key,[])
                if len(targets)!=1:
                    flags.add('unresolved dependency');unresolved=True;continue
                child=targets[0]
                if current==slot: direct.append(child)
                if child==slot: flags.add('dependency cycle')
                if child not in seen:todo.append(child)
        if unresolved or 'dependency limit' in flags: flags.add('dependency coverage incomplete')
        ident=tag(('|'.join([x['base'],*sorted(deps),*sorted(flags)])).encode())
        same=ident==old.get('id');complete=x['proof']!='Incomplete'
        changed=bool(old and not same and complete) or bool(old.get('changed'))
        decision=old.get('decision','') if same and complete else ''
        if decision not in ('','Accepted','Denied'):raise ValueError('Invalid decision')
        urgent=urgent or unresolved or 'dependency limit' in flags
        reopened=bool(same and old.get('reopened'))
        pending=not decision and (reopened or urgent or changed or mode=='strict' or (mode=='balanced' and bool(flags)))
        allowed = ('First seen','Revision changed','Accepted','Denied','Reopened')
        now = time.time()
        events = old.get('events',[])
        history = [e for e in events[-12:] if isinstance(e,list) and len(e)==2
                   and type(e[0]) is int and now-30*86400 <= e[0] <= now
                   and e[1] in allowed] if isinstance(events,list) else []
        if decision=='Denied' and x.get('enabled'):
            pending=True
        if not same:history.append([int(time.time() // 86400) * 86400,'Revision changed' if old else 'First seen'])
        added=old.get('added',[]) if same else sorted(flags-set(old.get('flags',[])))
        removed=old.get('removed',[]) if same else sorted(set(old.get('flags',[]))-flags) if complete else []
        x.update(id=ident,flags=sorted(flags),links=direct,decision=decision,pending=pending,urgent=urgent,
                 changed=changed,reopened=reopened,events=history[-12:],added=added,removed=removed)
