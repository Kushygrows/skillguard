import {createElement,useRef,useEffect} from 'react';
import {host,ROUTES_AREA,SIDEBAR_NAV_AREA,PALETTE_AREA} from '@hermes/plugin-sdk';

function mount(root) {
  const panel = document.createElement('section');
  panel.style.cssText = 'max-width:760px;margin:auto;padding:clamp(16px,5%,44px);line-height:1.55;color:var(--foreground)';
  root.replaceChildren(panel);
  function add(tag, text, parent = panel) {
    const element = document.createElement(tag);
    element.textContent = text;
    parent.append(element);
    return element;
  }
  add('small', 'SKILLGUARD   /   LOCAL PROFILE');
  add('h2', 'Skill review');
  add('p', 'Private guide · No connection to your inventory. Run these commands in a trusted local session. SkillGuard never blocks execution.');
  const topics = [
    ['Check coverage', '/skillguard scan', 'Checks skills reported by Hermes. Incomplete means evidence is missing. No matches does not mean safe.'],
    ['Review a change', '/skillguard pending', 'Use /skillguard inspect SG-… with a full reference. Match the local skill name before confirming. Chat history can retain names.'],
    ['Handle a risk', '/skillguard deny SG-…', 'Denial records a review only. If coverage is incomplete, neither decision is available. Verify the exact target in Hermes Skills before disabling. Stop if ambiguous. Retry /skillguard scan after resolving coverage.'],
    ['Clear records', '/skillguard forget', 'Confirm locally to clear decisions, notices, history and activity. This does not erase chat history, profile keys or backups.']
  ];
  const bar = add('div', '');
  bar.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap';
  const detail = add('section','');
  detail.style.cssText = 'margin-top:20px;padding:20px;border:1px solid var(--border);border-radius:12px;background:var(--card)';
  detail.setAttribute('aria-live','polite');
  detail.setAttribute('aria-atomic','true');
  const buttons = topics.map(([title],index) => {
    const button = add('button',title,bar);
    button.style.cssText = 'font:inherit;color:inherit;background:var(--card);border:1px solid var(--border);border-radius:8px;padding:10px;cursor:pointer';
    button.onclick = () => show(index);
    return button;
  });
  function show(index) {
    buttons.forEach((button,i) => {
      button.setAttribute('aria-pressed',String(i===index));
      button.style.borderColor = i===index ? 'currentColor' : 'var(--border)';
    });
    detail.replaceChildren();
    const [title, command, note] = topics[index];
    add('h3',title,detail);
    add('code',command,detail).style.overflowWrap = 'anywhere';
    add('p',note,detail);
  }
  show(0);
  return () => root.replaceChildren();
}

function Inspector() {
  const ref = useRef(null);
  useEffect(() => mount(ref.current), []);
  return createElement('div', {ref, style:{height:'100%', overflow:'auto'}});
}
export default {id:'skillguard',name:'SkillGuard',defaultEnabled:false,register(ctx){
 ctx.register({id:'review',area:ROUTES_AREA,data:{path:'/skillguard'},render:()=>createElement(Inspector)});
 ctx.register({id:'nav',area:SIDEBAR_NAV_AREA,data:{path:'/skillguard',label:'SkillGuard',codicon:'shield'}});
 ctx.register({id:'open',area:PALETTE_AREA,data:{id:'skillguard.open',label:'Open SkillGuard',run:()=>host.navigate('/skillguard')}});
}};
