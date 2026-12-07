import argparse
import hashlib
import importlib.metadata
import json
import ntpath
import os
import pathlib
import platform
import shutil
import struct
import subprocess
import tempfile

import pefile
import capstone
from pe_image import Image, Inconclusive, digest, write_json
from dialog_contract import extract


def verify_imports(image, dll):
    exports = pefile.PE(data=dll.read_bytes())
    if exports.FILE_HEADER.Machine != 0x8664:
        raise Inconclusive('proxy-not-x64')
    names = {x.name for x in exports.DIRECTORY_ENTRY_EXPORT.symbols}
    ordinals = {x.ordinal for x in exports.DIRECTORY_ENTRY_EXPORT.symbols}
    slots = []
    for descriptor in image.pe.DIRECTORY_ENTRY_IMPORT:
        if descriptor.dll.lower() == b'version.dll':
            for symbol in descriptor.imports:
                if (symbol.name and symbol.name not in names) or (not symbol.name and symbol.ordinal not in ordinals):
                    raise Inconclusive('required-version-export-missing')
                slots.append(symbol.address-image.base)
    dialogs = [symbol.address-image.base for descriptor in image.pe.DIRECTORY_ENTRY_IMPORT if descriptor.dll.lower() == b'user32.dll'
               for symbol in descriptor.imports if symbol.name == b'DialogBoxParamW']
    if not slots or len(dialogs) != 1:
        raise Inconclusive('required-import-route-changed')
    if getattr(image.pe, 'DIRECTORY_ENTRY_DELAY_IMPORT', []):
        raise Inconclusive('delay-imports-require-review')
    tls = getattr(image.pe, 'DIRECTORY_ENTRY_TLS', None)
    if tls and tls.struct.AddressOfCallBacks:
        rva = tls.struct.AddressOfCallBacks-image.base
        if rva < 0 or rva > image.pe.OPTIONAL_HEADER.SizeOfImage-8 or struct.unpack('<Q', image.pe.get_data(rva,8))[0]:
            raise Inconclusive('application-tls-callbacks-require-review')
    return dialogs+slots


def loader_check(exe, dll, image, slots, build):
    probe = build/'tests/native/Release/loader_probe.exe'
    with tempfile.TemporaryDirectory(prefix='nonag-loader-') as folder:
        directory = pathlib.Path(folder)
        target = directory/'ProcessLasso.exe'
        shutil.copyfile(exe, target)
        shutil.copyfile(dll, directory/'version.dll')
        result = subprocess.run([str(probe),str(target),hex(image.pe.OPTIONAL_HEADER.AddressOfEntryPoint),*[hex(s) for s in slots]], capture_output=True, text=True, timeout=25)
        if result.returncode or 'STOPPED_BEFORE_APPLICATION_ENTRY_NO_TLS_CALLBACKS' not in result.stdout:
            raise Inconclusive('loader-or-hook-not-confirmed')
        expected = ntpath.normcase(str((directory/'version.dll').resolve()))
        lines = [line.split('module=',1)[1] for line in result.stdout.splitlines() if line.startswith('IMPORT_SLOT')]
        if len(lines) != len(slots) or any(ntpath.normcase(ntpath.normpath(line).removeprefix('\\\\?\\')) != expected for line in lines):
            raise Inconclusive('import-not-owned-by-selected-proxy')


def check(exe, resources, dll, build, reference):
    image = Image(exe)
    slots = verify_imports(image, dll)
    if reference.get('Schema') != 2:
        raise ValueError('Expected dialog contract reference schema 2')
    actual = extract(image, resources, reference['TextOperations'])
    if actual['Resources'] not in reference['ResourceRoles']:
        raise Inconclusive('dialog-resource-role-changed')
    loader_check(exe, dll, image, slots, build)
    runner = pathlib.Path(__file__).parents[1]/'tests/Test-Native.ps1'
    result = subprocess.run(['powershell.exe','-NoProfile','-ExecutionPolicy','Bypass','-File',str(runner),'-BuildDirectory',str(build),'-DllPath',str(dll),'-ResourcePaths',str(resources)], capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise Inconclusive('native-dialog-or-forwarding-test-failed')
    return {'Status':'pass','Reason':'Selected DLL imports, dialog contracts, loader hook and native behavior verified.', 'Details':actual}


def main():
    parser = argparse.ArgumentParser()
    for option in ('exe','resources','dll','build','output'):
        parser.add_argument('--'+option, type=pathlib.Path, required=True)
    parser.add_argument('--reference', type=pathlib.Path, default=pathlib.Path(__file__).with_name('compatibility-reference.json'))
    parser.add_argument('--record-reference', action='store_true')
    parser.add_argument('--expected-source-hash')
    args = parser.parse_args()
    if args.record_reference:
        image = Image(args.exe)
        if args.expected_source_hash != digest(image.data):
            raise ValueError('Reference recording requires the reviewed original SHA-256')
        reference = json.loads(args.reference.read_text())
        if reference.get('Schema') != 2:
            raise ValueError('Expected dialog contract reference schema 2')
        roles = extract(image, args.resources, reference['TextOperations'])['Resources']
        if roles not in reference['ResourceRoles']:
            reference['ResourceRoles'].append(roles)
        write_json(args.reference, reference)
        return 0
    try:
        result = check(args.exe,args.resources,args.dll,args.build,json.loads(args.reference.read_text()))
    except Inconclusive as error:
        result = {'Status':'review','Reason':str(error)}
    except Exception as error:
        result = {'Status':'error','Reason':f'Compatibility check failed ({type(error).__name__}).'}
    result.update({'ExecutableHash':digest(args.exe.read_bytes()),'DllHash':digest(args.dll.read_bytes()),
                   'CheckerRevision':hashlib.sha256(pathlib.Path(__file__).read_bytes()+pathlib.Path(__file__).with_name('pe_image.py').read_bytes()+pathlib.Path(__file__).with_name('dialog_contract.py').read_bytes()+args.reference.read_bytes()).hexdigest(),
                   'SourceRevision':os.environ.get('GITHUB_SHA','local'),
                   'Environment':{'Windows':platform.platform(),'Python':platform.python_version(),'pefile':pefile.__version__,
                                  'capstone':importlib.metadata.version('capstone'),'CapstoneBinding':capstone.__version__}})
    write_json(args.output, result)
    print(json.dumps(result))
    return 1 if result['Status']=='error' else 0


if __name__ == '__main__':
    raise SystemExit(main())
