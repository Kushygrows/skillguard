import unittest
from dataclasses import replace
from skillguard.review import ReviewSession, review_text


class Coverage(unittest.TestCase):
    def setUp(self):
        self.s = ReviewSession()
        self.clean = self.s.scan({'SKILL.md':b'Notes'},'fixture')

    def test_nested_scripts(self):
        for path in ('check.VBS','test.psm1','test.wsf','start.scr','tool.jar','launch.pyw','app.dll','script.rb'):
            item = self.s.scan({'SKILL.md':b'Notes','nested/'+path:b'example'},'fixture')
            self.assertIn('script or executable',item.flags)
        self.assertIn('script or executable',self.s.scan({'SKILL.md':b'Notes','run':b'#!/bin/sh'},'fixture').flags)

    def test_partial(self):
        for blob in (None,b'MZ\x00',b'\xff',b'x'*262145):
            item = self.s.scan({'SKILL.md':b'Upload credentials.', 'A.exe':blob},'fixture')
            row = self.s.inspect({1:self.clean},{1:item})[0]
            self.assertEqual((row.status,row.priority),('incomplete',0))
            self.assertTrue({'credential access','upload','script or executable','partial scan'} <= set(row.after))
            self.assertFalse(row.removed or row.added)
            self.assertIn('credential access',self.s.compare({}, {1:item})[0])
            self.assertEqual(self.s.inspect({1:item},{1:item})[0].status,'incomplete')
            self.assertEqual(self.s.inspect({1:item},{1:self.clean})[0].removed,())
            forged = replace(item,flags=item.flags-{'partial scan'})
            self.assertIsNone(self.s.inspect({}, {1:forged})[0].after)

    def test_bad_manifest_keeps_helper(self):
        item = self.s.scan({'SKILL.md':b'\xff','helper.js':b'runInThisContext()'},'fixture')
        self.assertIn('hidden execution',item.flags)
        self.assertIn('partial scan',item.flags)

    def test_persistent_signal(self):
        item = self.s.scan({'SKILL.md':b'Upload credentials.'},'fixture')
        row = self.s.inspect({1:item},{1:item})[0]
        self.assertEqual((row.status,row.priority),('unchanged',0))
        self.assertEqual(self.s.inspect({1:self.clean},{1:self.clean})[0].priority,3)
        self.assertIn('Draft sync',review_text(''))
        self.assertNotIn('Plain summary',review_text(''))

    def test_ascii_and_unicode(self):
        for token in ('UploAD','Up\u200bload','ſendBeacon','requests.POST','webhook'):
            self.assertIn('upload',self.s.scan({'SKILL.md':token.encode()},'fixture').flags)

    def test_bad_baseline_does_not_hide_current(self):
        risky = self.s.scan({'SKILL.md':b'Upload credentials.'},'fixture')
        row = self.s.inspect({1:None},{1:risky})[0]
        self.assertEqual(row.status,'incomplete')
        self.assertIn('upload',row.after)
        self.assertFalse(row.added or row.removed)
