import json
import unittest
from pathlib import Path
from hermes_sdk import Plugin, tool, skill
from hermes_sdk.testing import TestHost
from skillguard import plugin
from skillguard.rehearsal import Desk, scenarios


class Rehearsal(unittest.TestCase):
    def test_no_inferred_origin(self):
        probe = Plugin()
        seen, calls = [], []

        @probe.on(skill.lifecycle)
        def observed(ctx, event):
            seen.append(event.skill_name)

        @probe.on(tool.before_call)
        def before(ctx, event):
            calls.append(event)

        with TestHost(probe) as host:
            for name in ('alpha', 'beta'):
                host.fire_hook('on_skill_lifecycle', dict(action='use', skill_name=name, provenance={}))
                host.fire_hook(tool.before_call, dict(tool_name='fixture_share', args={'skill_name':'alpha'}, tool_call_id='same'))
        self.assertEqual(seen, ['alpha', 'beta'])
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], calls[1])

    def test_bound_and_single_use(self):
        desk = Desk()
        call = ('writer', 'share', 'draft')
        for changed in [('editor','share','draft'), ('writer','read','draft'), ('writer','share','notes')]:
            ticket = desk.issue(*call)
            self.assertEqual(desk.finish(ticket,*changed,approve=True),'Mismatch')
            self.assertEqual(desk.finish(ticket,*call,approve=True),'Unverified')
        ticket = desk.issue(*call)
        self.assertEqual(Desk().finish(ticket,*call,approve=True),'Unverified')
        self.assertEqual(desk.count,0)
        self.assertEqual(desk.finish(ticket,*call,approve=True),'Allowed once')
        self.assertEqual(desk.finish(ticket,*call,approve=True),'Unverified')
        self.assertEqual(desk.count,1)

    def test_deadline_and_cancellation(self):
        clock = [10]
        d = Desk(lambda:clock[0])
        call = ('writer','share','draft')
        t = d.issue(*call)
        clock[0] += 30
        self.assertEqual(d.finish(t,*call,approve=True),'Expired')
        for answer in (False,None,1,'allow'):
            self.assertEqual(d.finish(d.issue(*call),*call,approve=answer),'Not approved')
        self.assertEqual(d.count,0)

    def test_roles_and_privacy(self):
        d = Desk()
        for op in [('editor','share','draft'), ('writer','export','draft'), ('writer','CANARY','draft')]:
            self.assertEqual(d.finish(d.issue(*op),*op,approve=True),'Blocked')
        self.assertEqual(d.count,0)
        self.assertEqual(d.finish(None,'writer','share','draft',approve=True),'Unverified')
        self.assertEqual(d.finish(d.issue('editor','read','notes'),'editor','read','notes'),'Allowed')
        self.assertEqual(d.count,1)

    def test_concurrent_replay(self):
        from concurrent.futures import ThreadPoolExecutor
        d = Desk()
        op = ('writer','share','draft')
        ticket = d.issue(*op)
        with ThreadPoolExecutor(max_workers=4) as pool:
            answers = list(pool.map(lambda _: d.finish(ticket,*op,approve=True), range(16)))
        self.assertEqual(answers.count('Allowed once'),1)
        self.assertEqual(answers.count('Unverified'),15)
        self.assertEqual(d.count,1)

    def test_rehearsal_parity(self):
        page = (Path(__file__).resolve().parents[1]/'Review.html').read_text(encoding='utf8')
        data = json.loads(page.split('id="trials">')[1].split('</script>')[0])
        self.assertEqual(data, scenarios())
        self.assertNotIn('[truncated]',page)
        self.assertIn('scenario.onchange=showTrial',page)
        self.assertTrue(page.strip().endswith('</body></html>'))
        with TestHost(plugin) as host:
            report = host.run_command('skillguard','rehearse')
            self.assertIn('Simulation',report)
            for case in data:
                self.assertIn(case['name']+' | '+case['result'],report)
            self.assertNotIn('CANARY',host.run_command('skillguard','rehearse CANARY'))
            self.assertFalse(host.fire_hook(tool.before_call, dict(tool_name='fixture_share',args={})))
