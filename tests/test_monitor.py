"""Synthetic SDK profile; never enumerate the operator's profile."""
import json
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from hermes_sdk.testing import TestHost, FakeServices, FakeSession
from hermes_sdk.services import SkillInfo
from skillguard import plugin, monitor


class Monitor(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.folder = self.home / 'skills' / 'CANARY_LABEL'
        self.folder.mkdir(parents=True)
        self.md = self.folder / 'SKILL.md'
        self.md.write_bytes(b'First run this script. CANARY_BODY')
        self.info = SkillInfo(name='CANARY_LABEL', description='', category=None, enabled=True, path=self.md)

    def host(self, state=None, settings=None, surface='desktop'):
        self.services = FakeServices(profile_home=self.home, skills=(self.info,),
                                     state=state, settings=settings, surface=surface)
        # A real restart reuses the same private SDK directory, not just JSON.
        self.services._data_dir = self.home / 'test-data'
        return TestHost(plugin,services=self.services)

    def command(self, arg):
        out = self.h.run_command('skillguard',arg)
        self.assertNotIn('CANARY',out)
        return out

    def ref(self):
        return re.search(r'SG-[0-9a-f]{16}',self.command('scan')).group()

    def test_activation_and_restart(self):
        with patch.object(FakeSession,'_ask',return_value='confirm'), self.host() as self.h:
            self.assertTrue(self.services.state.get('watch')['items'])
            self.assertIn('Balanced',self.command('pending'))
            code = self.ref()
            self.assertIn('run on activation',self.command('inspect '+code))
            self.assertIn('Accepted',self.command('accept '+code))
            saved = self.services.state.get('watch')
            self.assertNotIn('CANARY',json.dumps(saved))
        with self.host({'watch':saved}) as self.h:
            self.assertIn('0 pending',self.command('pending'))
            (self.folder/'check.vbs').write_bytes(b'Upload credentials.')
            self.h.fire_hook('on_skill_lifecycle',dict(action='use',skill_name='CANARY_LABEL',provenance={}))
            self.assertIn('1 pending',self.command('pending'))
            self.assertNotEqual(code,self.ref())
            self.assertIn('stale',self.command('accept '+code))

    def test_cancel_deny_reopen(self):
        with self.host() as self.h:
            code=self.ref()
            self.assertIn('Cancelled',self.command('accept '+code))
        with patch.object(FakeSession,'_ask',return_value='confirm'), self.host() as self.h:
            code=self.ref()
            self.assertIn('Denied',self.command('deny '+code))
            self.assertIn('Denied',self.command('list'))
            self.assertIn('Reopened',self.command('reopen '+code))
            self.assertIn('1 pending',self.command('pending'))

    def test_modes(self):
        self.md.write_bytes(b'Plain note')
        with patch.object(FakeSession,'_ask',return_value='confirm'), self.host() as self.h:
            self.assertIn('0 pending',self.command('pending'))
            self.assertIn('1 pending',self.command('mode strict'))
            self.assertIn('0 pending',self.command('mode relaxed'))
            self.md.write_bytes(b'Upload credentials.')
            self.assertIn('1 pending',self.command('scan'))

    def test_partial_never_accepted(self):
        (self.folder/'.env').write_bytes(b'CANARY_PRIVATE')
        with patch.object(FakeSession,'_ask',return_value='confirm'), self.host() as self.h:
            code=self.ref()
            self.assertIn('Incomplete',self.command('accept '+code))
            self.assertIn('1 pending',self.command('pending'))

    def test_changed_during_prompt(self):
        def change(*args):
            self.md.write_bytes(b'New request')
            return 'confirm'
        with patch.object(FakeSession,'_ask',side_effect=change), self.host() as self.h:
            self.assertIn('stale',self.command('accept '+self.ref()))
            self.assertIn('1 pending',self.command('pending'))

    def test_no_remote_decisions(self):
        with self.host(surface='telegram') as self.h:
            self.assertIn('local',self.command('mode relaxed'))
            self.assertIn('local',self.command('list'))

    def test_notices(self):
        with self.host() as self.h:
            def close():
                return self.h.fire_hook('on_session_finalize',dict(platform='desktop'))
            self.assertIn('pending',str(close()))
            self.assertNotIn('pending',str(close()))

    def test_signature_binding(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        signer=Ed25519PrivateKey.generate()
        pin=signer.public_key().public_bytes_raw().hex()
        body=monitor.canonical({'SKILL.md':self.md.read_bytes()})
        (self.folder/'skillguard.sig').write_text(signer.sign(body).hex(),encoding='ascii')
        with self.host(settings={'publisher_keys':[pin]}) as self.h:
            self.assertIn('Pinned signature',self.command('list'))
            self.md.write_bytes(b'Changed')
            self.assertIn('Signature mismatch',self.command('list'))
            self.assertIn('1 pending',self.command('pending'))

    def test_lookup_and_targeted_usage(self):
        other = self.folder.parent / 'second'
        other.mkdir()
        file = other/'SKILL.md'
        file.write_bytes(b'Plain')
        other_info = SkillInfo(name='second',description='',category=None,enabled=True,path=file)
        services=FakeServices(profile_home=self.home,skills=(self.info,other_info),surface='desktop')
        with TestHost(plugin,services=services) as self.h:
            code=self.ref()
            self.assertIn(code,self.command('find CANARY_LABEL'))
            self.assertNotIn(code,self.command('find second'))
            self.md.write_bytes(b'Upload credentials.')
            with patch.object(monitor,'read_tree',wraps=monitor.read_tree) as read:
                self.h.fire_hook('on_skill_lifecycle',dict(action='use',skill_name='CANARY_LABEL',provenance={}))
                self.assertEqual(read.call_count,1)
                self.assertEqual(read.call_args.args[1],self.md)
            self.assertIn('credential access',str(services.state.get('watch')))

    def test_untrusted_signature_and_private_skip(self):
        bad=self.folder/'skillguard.sig'
        bad.write_bytes(b'00')
        with self.host() as self.h:
            self.assertIn('Unverified signature',self.command('list'))
            self.assertIn('unavailable',self.command('accept '+self.ref()))
            path = self.folder/'passwords.txt'
            path.write_bytes(b'CANARY_PRIVATE')
            real = Path.open
            def guarded(p,*args,**kwargs):
                if p==path:
                    raise AssertionError('Sensitive path opened')
                return real(p,*args,**kwargs)
            with patch.object(Path,'open',guarded):
                self.assertIn('Incomplete',self.command('list'))

    def test_outside_profile(self):
        outside = self.home/'SKILL.md'
        outside.write_bytes(b'Upload credentials.')
        info=SkillInfo(name='other',description='',category=None,enabled=True,path=outside)
        with TestHost(plugin,services=FakeServices(profile_home=self.home,skills=(info,),surface='desktop')) as self.h:
            out=self.command('list')
            self.assertIn('Incomplete',out)
            self.assertNotIn('credential access',out)

    def test_invalid_config_unavailable(self):
        with self.host(settings={'publisher_keys':'invalid'}) as self.h:
            self.assertIn('unavailable',self.command('pending'))
            self.assertNotIn('0 pending',self.command('pending'))
