"""Do not turn a stale guest VA into an unchecked code write."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from malory_eden_module_map import (GuestModuleError, guest_code_maps, guest_modules,
                                        locator_at, resolve_locator, validate_locator)


PROGRAM = '0x0100000000010000'


def report(base=0x7100000000, program=PROGRAM):
    return (f'Process: 0x51 (Application)\nProgram Id: {program}\nLayout:\n'
            'Alias: 0x100 - 0x200\nModules:\n'
            f'  0x{base:X} - 0x{base+0xffff:X} nnSdk\n'
            f'  0x{base+0x10000:X} - 0x{base+0x2ffff:X} Bravely.nss\n')


def mappings(base=0x7100000000):
    return ('Mappings:\n'
            f'  0x{base:X} - 0x{base+0xfff:X} r-x Code ----- [0, 0]\n'
            f'  0x{base+0x1000:X} - 0x{base+0x1fff:X} r-- Code ----- [0, 0]\n'
            f'  0x{base+0x2000:X} - 0x{base+0x2fff:X} rw- CodeData ----- [0, 0]\n')


class EdenModuleMapTests(unittest.TestCase):
    def test_relocates_only_named_module_and_matching_program(self):
        initial = locator_at(0x7100010100, report())
        self.assertEqual(initial['locator']['name'], 'Bravely.nss')
        self.assertEqual(initial['locator']['offset'], 0x100)
        self.assertEqual(resolve_locator(**initial, info_report=report(0x7200000000)), '0x7200010100')
        with self.assertRaisesRegex(GuestModuleError, 'Program ID'):
            resolve_locator(**initial, info_report=report(program='0x0200000000010000'))
        with self.assertRaisesRegex(GuestModuleError, 'name/size'):
            resolve_locator(**initial, info_report=report().replace('Bravely.nss','OtherGame.nss'))

    def test_no_unnamed_or_data_address_guesses(self):
        with self.assertRaisesRegex(GuestModuleError, 'Code mapping'):
            locator_at(0x7100002000, f'Program Id: {PROGRAM}\nModules:\n', mappings())
        self.assertEqual(len(guest_code_maps(mappings())), 1)
        self.assertEqual(guest_modules(report())[0]['index'], 0)
        unnamed = locator_at(0x7100000100, f'Program Id: {PROGRAM}\nModules:\n', mappings())
        self.assertEqual(unnamed['locator']['kind'], 'code_mapping')
        self.assertEqual(resolve_locator(**unnamed, info_report=f'Program Id: {PROGRAM}\nModules:\n',
                                         mappings_report=mappings(0x7200000000)), '0x7200000100')

    def test_rejects_untrusted_locator_metadata(self):
        for bad in ({'kind':'module','name':'X','index':True,'size':100,'offset':0},
                    {'kind':'module','name':'X','index':1,'size':100,'offset':5},
                    {'kind':'module','name':'X\nY','index':1,'size':100,'offset':0},
                    {'kind':'code_mapping','name':'X','index':1,'size':100,'offset':0}):
            with self.subTest(bad=bad), self.assertRaises(GuestModuleError):
                validate_locator(bad)


if __name__ == '__main__':
    unittest.main()
