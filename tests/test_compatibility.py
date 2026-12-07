import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
sys.path.insert(0,str(pathlib.Path(__file__).parents[1]/'scripts'))
import check_compatibility as compatibility
from pe_image import Image, Inconclusive, dialog_role
from dialog_contract import Flow, UNKNOWN, extract, text_storage

ROOT=pathlib.Path(__file__).parents[1]
BUILD=ROOT/'build'
DLL=ROOT/'bin/version.dll'
HARNESS=BUILD/'tests/native/Release/dialog_harness.exe'


class FlowTests(unittest.TestCase):
    def flow(self, code):
        image = Image.__new__(Image)
        image.base = 0x140000000
        image.functions = [(0x1000, 0x1000+len(code))]
        image.starts = [0x1000]
        image.md = Cs(CS_ARCH_X86, CS_MODE_64)
        image.md.detail = True
        image.imports = {}
        image.pe = types.SimpleNamespace(
            get_data=lambda rva, size: code[rva-0x1000:rva-0x1000+size],
            get_section_by_rva=lambda rva: types.SimpleNamespace(Characteristics=0x20000000),
        )
        return Flow(image, image.functions[0])

    def value(self, flow, name):
        index = len(flow.instructions)-1
        return flow.one(flow.reg(index, name), index, 'unresolved')

    def test_register_copies_and_nops_preserve_argument(self):
        for code in ('41b8910200004489c34189d990', '9041b99102000090'):
            self.assertEqual(self.value(self.flow(bytes.fromhex(code)), 'r9'), 0x291)

    def test_stack_aliases_and_frame_changes_preserve_field(self):
        for code, displacement in (
            ('4883ec40488d6c2420c745089102000090', 40),
            ('4883ec60488d5c2430c743109102000090', 64),
        ):
            flow = self.flow(bytes.fromhex(code))
            end = len(flow.instructions)-1
            stack = self.value(flow, 'rsp')
            self.assertEqual(flow.memory(end, stack[1]+displacement, 4), frozenset((0x291,)))

    def test_branch_values_must_agree(self):
        for body in (0x291, 0x1ce):
            code = bytes.fromhex('85c9740841b891020000eb0641b8')+struct.pack('<I', body)+b'\x90'
            flow = self.flow(code)
            if body == 0x291:
                self.assertEqual(self.value(flow, 'r8'), body)
            else:
                with self.assertRaisesRegex(Inconclusive, 'unresolved'):
                    self.value(flow, 'r8')

    def test_call_invalidates_volatile_registers(self):
        flow = self.flow(bytes.fromhex('bac3000000e8f00f000090'))
        with self.assertRaisesRegex(Inconclusive, 'unresolved'):
            self.value(flow, 'rdx')

    def test_partial_overwrite_invalidates_field(self):
        flow = self.flow(bytes.fromhex('c744242091020000c74424220000000090'))
        self.assertEqual(flow.memory(len(flow.instructions)-1, 32, 4), frozenset((UNKNOWN,)))

    def test_unknown_pointer_store_invalidates_field(self):
        for store in ('8910', '895008'):
            flow = self.flow(bytes.fromhex('c744242091020000'+store+'90'))
            self.assertEqual(flow.memory(len(flow.instructions)-1, 32, 4), frozenset((UNKNOWN,)))

    def test_record_pointer_escape_invalidates_field(self):
        flow = self.flow(bytes.fromhex('c744242091020000488d4c2420e8f00f000090'))
        self.assertEqual(flow.memory(len(flow.instructions)-1, 32, 4), frozenset((UNKNOWN,)))

    def test_unknown_instruction_writing_argument_requires_review(self):
        flow = self.flow(bytes.fromhex('41b89102000041ffc890'))
        with self.assertRaisesRegex(Inconclusive, 'unresolved'):
            self.value(flow, 'r8')

    def test_analysis_budget_requires_review(self):
        flow = self.flow(b'\x90'*20)
        with patch('dialog_contract.LIMIT', 4), self.assertRaisesRegex(Inconclusive, 'analysis-limit'):
            self.value(flow, 'r8')

    def test_truncated_address_is_not_a_callback(self):
        original = self.flow(bytes.fromhex('4c8d0df9ffffff90'))
        original.callback(len(original.instructions)-1)
        flow = self.flow(bytes.fromhex('4c8d0df9ffffff4589c990'))
        with self.assertRaisesRegex(Inconclusive, 'callback'):
            flow.callback(len(flow.instructions)-1)

    def test_truncated_lea_is_not_a_callback(self):
        for code in ('448d0df9ffffff90', '66448d0df8ffffff90'):
            with self.subTest(code=code):
                flow = self.flow(bytes.fromhex(code))
                with self.assertRaisesRegex(Inconclusive, 'callback'):
                    flow.callback(len(flow.instructions)-1)

    def test_truncated_address_arithmetic_is_not_a_callback(self):
        for operation in ('4183c100', '4183e900'):
            with self.subTest(operation=operation):
                flow = self.flow(bytes.fromhex('4c8d0df9ffffff'+operation+'90'))
                with self.assertRaisesRegex(Inconclusive, 'callback'):
                    flow.callback(len(flow.instructions)-1)

    def test_dword_arithmetic_wraps(self):
        for code, expected in (
            ('41b9ffffffff4183c10190', 0),
            ('41b9000000004183e90190', 0xffffffff),
        ):
            with self.subTest(code=code):
                self.assertEqual(self.value(self.flow(bytes.fromhex(code)), 'r9'), expected)

    def test_unsupported_loop_update_requires_review(self):
        flow = self.flow(bytes.fromhex('41b89102000041ffc085c975f990'))
        with self.assertRaises(Inconclusive):
            self.value(flow, 'r8')

    def test_second_operand_memory_write_invalidates_field(self):
        flow = self.flow(bytes.fromhex('c7442420910200008744242090'))
        self.assertEqual(flow.memory(len(flow.instructions)-1, 32, 4), frozenset((UNKNOWN,)))

    def test_escaped_record_can_overwrite_other_fields(self):
        flow = self.flow(bytes.fromhex('48c744242800100000488d4c2420e8f00f000090'))
        flow.records.add(32)
        self.assertEqual(flow.memory(len(flow.instructions)-1, 40, 8), frozenset((UNKNOWN,)))

    def test_interior_record_pointer_escape_invalidates_all_fields(self):
        fields = bytes.fromhex('c74424209102000048c744242800100000c744243000000000')
        for argument in ('488d4c24', '488d5424', '4c8d4424', '4c8d4c24'):
            for offset in (1, 8, 16, 23):
                with self.subTest(argument=argument, offset=offset):
                    code = fields+bytes.fromhex(argument)+bytes((32+offset,))+bytes.fromhex('e8f00f000090')
                    flow = self.flow(code)
                    flow.records.add(32)
                    for position, size in ((32, 4), (40, 8), (48, 4)):
                        self.assertEqual(flow.memory(len(flow.instructions)-1, position, size), frozenset((UNKNOWN,)))

    def test_pointer_past_record_preserves_fields(self):
        flow = self.flow(bytes.fromhex('c744242091020000488d4c2438e8f00f000090'))
        flow.records.add(32)
        self.assertEqual(flow.memory(len(flow.instructions)-1, 32, 4), frozenset((0x291,)))

    def test_text_dialog_ignores_adjacent_string_storage(self):
        code = bytes.fromhex('4883ec60e8000100004883c0184889442430488d4c2438e800010000'
                             '488d4424304889442420bac3000000488b0d00010000')
        code += bytes.fromhex('4c8d0d')+struct.pack('<i', -len(code)-7)
        call = len(code)
        code += bytes.fromhex('ff1500020000b80000000090')
        flow = self.flow(code)
        flow.image.version = '0.0.0.0'
        flow.image.imports[flow.instructions[0].address+call+6+0x200] = 'DialogBoxParamW'
        with patch('dialog_contract.resource_roles', return_value={}):
            with self.assertRaisesRegex(Inconclusive, 'required-dialog-role-missing'):
                extract(flow.image, pathlib.Path('unused'))

    def test_incoming_memory_does_not_prove_text_storage(self):
        self.assertFalse(text_storage((('incoming', 8, 8),)))


class ResourceRoleTests(unittest.TestCase):
    def dialog(self, width=120, control_id=100):
        header = struct.pack('<HHIIIHhhhh', 1, 0xffff, 0, 0, 0, 1, 0, 0, width, 40)
        control = struct.pack('<IIIhhhhI', 0, 0, 0, 1, 1, 60, 10, control_id)
        return header+b'\x00'*6+control+b'\xff\xff\x82\x00'+('Reminder\0').encode('utf-16-le')+b'\x00\x00'

    def test_geometry_changes_preserve_role(self):
        self.assertEqual(dialog_role(self.dialog()), dialog_role(self.dialog(width=160)))

    def test_control_identity_changes_role(self):
        self.assertNotEqual(dialog_role(self.dialog()), dialog_role(self.dialog(control_id=101)))

    def test_truncated_resource_requires_review(self):
        with self.assertRaises(Inconclusive):
            dialog_role(self.dialog()[:-1])


@unittest.skipUnless(HARNESS.exists() and DLL.exists(),'Build native tooling first')
class ImportTests(unittest.TestCase):
    def test_required_imports_are_resolved(self):
        image=Image(HARNESS)
        slots=compatibility.verify_imports(image,DLL)
        self.assertGreaterEqual(len(slots),4)

    def test_missing_export_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            dll=pathlib.Path(folder)/'version.dll'
            data=bytearray(DLL.read_bytes())
            pe=pefile.PE(data=data)
            exports=pe.DIRECTORY_ENTRY_EXPORT.struct
            offset=pe.get_offset_from_rva(exports.AddressOfFunctions+(9-exports.Base)*4)
            struct.pack_into('<I',data,offset,0)
            dll.write_bytes(data)
            with self.assertRaisesRegex(Inconclusive,'export-missing'):
                compatibility.verify_imports(Image(HARNESS),dll)

    def test_wrong_architecture_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            dll=pathlib.Path(folder)/'version.dll'
            data=bytearray(DLL.read_bytes())
            pe=struct.unpack_from('<I',data,0x3c)[0]
            struct.pack_into('<H',data,pe+4,0x14c)
            dll.write_bytes(data)
            with self.assertRaisesRegex(Inconclusive,'not-x64'):
                compatibility.verify_imports(Image(HARNESS),dll)

    def test_tls_callback_is_rejected_before_launch(self):
        image=Image(HARNESS)
        image.pe.DIRECTORY_ENTRY_TLS=types.SimpleNamespace(struct=types.SimpleNamespace(AddressOfCallBacks=image.base+0x1000))
        original=image.pe.get_data
        with patch.object(image.pe,'get_data',side_effect=lambda rva,size:struct.pack('<Q',image.base+0x1234) if rva==0x1000 and size==8 else original(rva,size)):
            with self.assertRaisesRegex(Inconclusive,'tls-callbacks'):
                compatibility.verify_imports(image,DLL)

    def test_native_probe_stops_before_tls_callback(self):
        fixture=BUILD/'tests/native/Release/tls_fixture.exe'
        pe=pefile.PE(data=fixture.read_bytes())
        self.assertTrue(pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks)
        result=subprocess.run([str(BUILD/'tests/native/Release/loader_probe.exe'),str(fixture),hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),'0x1000'],capture_output=True,text=True,timeout=25)
        self.assertEqual(result.returncode,1)
        self.assertIn('UNSAFE_ENTRY_OR_TLS',result.stdout)
        self.assertNotIn('STOPPED_BEFORE_APPLICATION_ENTRY_NO_TLS_CALLBACKS',result.stdout)


@unittest.skipUnless(os.environ.get('NONAG_FIXTURE_ROOT'),'Local vendor fixtures not configured')
class RealCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.fixtures=pathlib.Path(os.environ['NONAG_FIXTURE_ROOT'])
        self.reference=json.loads((ROOT/'scripts/compatibility-reference.json').read_text())

    def test_reviewed_originals_and_real_dialog_resources(self):
        for version in ('18.3.0.34','18.4.0.48','19.0.0.94','19.1.0.46','19.2.0.40'):
            with self.subTest(version=version):
                directory=self.fixtures/version
                result=compatibility.check(directory/'ProcessLasso.exe',directory/'pl_rsrc_english.dll',DLL,BUILD,self.reference)
                self.assertEqual(result['Status'],'pass')

    def test_changed_dialog_argument_and_callback_require_review(self):
        directory=self.fixtures/'18.4.0.48'
        source=directory/'ProcessLasso.exe'
        resource=directory/'pl_rsrc_english.dll'
        patterns=[(bytes.fromhex('bac3000000'),bytes.fromhex('bac4000000')),
                  (bytes.fromhex('895c2448'),bytes.fromhex('895c244c'))]
        for before,after in patterns:
            data=source.read_bytes()
            self.assertIn(before,data)
            with tempfile.TemporaryDirectory() as folder:
                changed=pathlib.Path(folder)/'ProcessLasso.exe'
                changed.write_bytes(data.replace(before,after))
                with self.assertRaises(Inconclusive):
                    compatibility.check(changed,resource,DLL,BUILD,self.reference)

    def test_resource_role_change_requires_review(self):
        directory=self.fixtures/'18.4.0.48'
        source=directory/'pl_rsrc_english.dll'
        pe=pefile.PE(data=source.read_bytes())
        block=next(name for kind in pe.DIRECTORY_ENTRY_RESOURCE.entries if kind.id==6 for name in kind.directory.entries if name.id==0x291//16+1)
        record=block.directory.entries[0].data.struct
        data=bytearray(source.read_bytes())
        offset=pe.get_offset_from_rva(record.OffsetToData)
        for index in range(0x291%16+1):
            length=struct.unpack_from('<H',data,offset)[0]
            offset+=2
            if index==0x291%16:
                self.assertGreater(length,0)
                data[offset:offset+2]=b'X\x00'
            offset+=length*2
        with tempfile.TemporaryDirectory() as folder:
            resource=pathlib.Path(folder)/'pl_rsrc_english.dll'
            resource.write_bytes(data)
            with self.assertRaisesRegex(Inconclusive,'resource-role'):
                compatibility.check(directory/'ProcessLasso.exe',resource,DLL,BUILD,self.reference)

    def test_unrelated_callback_switch_change_preserves_contract(self):
        directory=self.fixtures/'19.0.0.94'
        source=directory/'ProcessLasso.exe'
        data=bytearray(source.read_bytes())
        pe=pefile.PE(data=data)
        offset=pe.get_offset_from_rva(0xd818)
        struct.pack_into('<I', data, offset, 0xcbf0)
        with tempfile.TemporaryDirectory() as folder:
            changed=pathlib.Path(folder)/'ProcessLasso.exe'
            changed.write_bytes(data)
            self.assertEqual(compatibility.check(changed,directory/'pl_rsrc_english.dll',DLL,BUILD,self.reference)['Status'], 'pass')

    def test_changed_reminder_body_requires_review(self):
        directory=self.fixtures/'19.0.0.94'
        source=directory/'ProcessLasso.exe'
        data=source.read_bytes()
        body=bytes.fromhex('41b891020000')
        self.assertIn(body, data)
        with tempfile.TemporaryDirectory() as folder:
            changed=pathlib.Path(folder)/'ProcessLasso.exe'
            changed.write_bytes(data.replace(body, bytes.fromhex('41b892020000'), 1))
            with self.assertRaises(Inconclusive):
                compatibility.check(changed,directory/'pl_rsrc_english.dll',DLL,BUILD,self.reference)


if __name__=='__main__': unittest.main()
