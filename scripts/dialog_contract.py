import collections
import functools

from capstone import CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

from pe_image import Inconclusive, canonical, digest, resource_roles


LIMIT = 65536
UNKNOWN = ('unknown',)
VOLATILE = {'rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11'}
ARGUMENTS = ('rcx', 'rdx', 'r8', 'r9')


def register(name):
    aliases = {'eax': 'rax', 'ax': 'rax', 'al': 'rax', 'ah': 'rax',
               'ebx': 'rbx', 'bx': 'rbx', 'bl': 'rbx', 'bh': 'rbx',
               'ecx': 'rcx', 'cx': 'rcx', 'cl': 'rcx', 'ch': 'rcx',
               'edx': 'rdx', 'dx': 'rdx', 'dl': 'rdx', 'dh': 'rdx',
               'esi': 'rsi', 'si': 'rsi', 'sil': 'rsi',
               'edi': 'rdi', 'di': 'rdi', 'dil': 'rdi',
               'esp': 'rsp', 'sp': 'rsp', 'spl': 'rsp',
               'ebp': 'rbp', 'bp': 'rbp', 'bpl': 'rbp'}
    if name in aliases:
        return aliases[name]
    if name.startswith('r') and name[-1:] in ('d', 'w', 'b') and name[1:-1].isdigit():
        return name[:-1]
    return name


def imported(image, instruction):
    if instruction.mnemonic not in ('call', 'jmp') or not instruction.operands:
        return None
    operand = instruction.operands[0]
    if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
        return image.imports.get(instruction.address + instruction.size + operand.mem.disp)
    return None


def offset(value, amount):
    if value == UNKNOWN:
        return UNKNOWN
    if isinstance(value, int):
        return value + amount
    if value[0] in ('stack', 'address'):
        return (value[0], value[1] + amount)
    if amount == 0:
        return value
    return ('offset', value, amount)


def dword(value):
    if isinstance(value, int):
        return value & 0xffffffff
    if value[0] in ('argument', 'nonnegative'):
        return value
    return UNKNOWN


def text_storage(values):
    return bool(values) and all(value == ('text-storage',) or (isinstance(value, tuple) and value[0] == 'offset'
                               and value[2] == 24 and isinstance(value[1], tuple) and value[1][0] == 'return') for value in values)


def outside_frame(value):
    if text_storage((value,)):
        return True
    if isinstance(value, tuple) and value[0] in ('incoming', 'argument'):
        return True
    if isinstance(value, tuple) and value[0] == 'offset':
        return outside_frame(value[1])
    return False


def text_operation_fingerprint(image, address):
    pending = [address]
    visited = set()
    blocks = []
    while pending:
        target = pending.pop(0)
        start, end = image.function(target)
        if start in visited:
            continue
        visited.add(start)
        if len(visited) > 16 or end-start > 4096:
            raise Inconclusive('text-summary-analysis-limit')
        instructions = list(image.md.disasm(image.pe.get_data(start, end-start), image.base+start))
        blocks.append(image.normalize(instructions))
        for item in instructions:
            if item.group(CS_GRP_JUMP):
                if item.operands[0].type != X86_OP_IMM:
                    raise Inconclusive('text-summary-indirect-jump')
                destination = item.operands[0].imm
                if not image.base+start <= destination < image.base+end:
                    pending.append(destination)
    return digest(canonical(blocks))


class Flow:
    def __init__(self, image, bounds, text_operations=(), shadow=False):
        self.image = image
        self.bounds = bounds
        start, end = bounds
        self.instructions = list(image.md.disasm(image.pe.get_data(start, end-start), image.base+start))
        self.positions = {item.address: index for index, item in enumerate(self.instructions)}
        self.predecessors = collections.defaultdict(list)
        for index, item in enumerate(self.instructions):
            if item.group(CS_GRP_JUMP):
                operand = item.operands[0]
                if operand.type == X86_OP_IMM and operand.imm in self.positions:
                    self.predecessors[self.positions[operand.imm]].append(index)
                if item.mnemonic == 'jmp':
                    continue
            if item.mnemonic not in ('ret', 'int3', 'ud2') and index+1 < len(self.instructions):
                self.predecessors[index+1].append(index)
        self.cache = {}
        self.active = set()
        self.steps = 0
        self.records = set()
        self.text_operations = text_operations
        self.shadow = shadow
        self.pointer_flow = None
        self.assumptions = set()

    def fail(self, reason, index):
        raise Inconclusive(f'{reason} at {self.instructions[index].address:#x}')

    def evaluate(self, index, operand, address=False):
        if operand.type == X86_OP_IMM:
            return frozenset((operand.imm,))
        if operand.type == X86_OP_REG:
            return self.reg(index, self.image.md.reg_name(operand.reg))
        if operand.type != X86_OP_MEM:
            return frozenset((UNKNOWN,))
        memory = operand.mem
        if memory.segment or memory.index:
            return frozenset((UNKNOWN,))
        if memory.base == X86_REG_RIP:
            value = ('address', self.instructions[index].address+self.instructions[index].size+memory.disp)
            return frozenset((value if address else ('global', value[1], operand.size),))
        values = self.reg(index, self.image.md.reg_name(memory.base)) if memory.base else frozenset((0,))
        addresses = frozenset(offset(value, memory.disp) for value in values)
        if address:
            return addresses
        result = set()
        for value in addresses:
            if isinstance(value, tuple) and value[0] == 'stack':
                result.update(self.memory(index, value[1], operand.size))
            else:
                result.add(('load', value, operand.size))
        return frozenset(result)

    def resolve(self, index, key):
        cache_key = (index, key)
        if cache_key in self.cache:
            return self.cache[cache_key]
        if cache_key in self.active:
            return frozenset((UNKNOWN,))
        self.steps += 1
        if self.steps > LIMIT:
            self.fail('dialog-analysis-limit', index)
        self.active.add(cache_key)
        try:
            if index == 0:
                if key == ('reg', 'rsp'):
                    result = frozenset((('stack', 0),))
                elif key[0] == 'reg' and key[1] in ARGUMENTS:
                    result = frozenset((('argument', ARGUMENTS.index(key[1])),))
                elif key[0] == 'memory' and key[1] >= 0:
                    result = frozenset((('incoming', key[1], key[2]),))
                else:
                    result = frozenset((UNKNOWN,))
            else:
                pending = list(self.predecessors[index])
                visited = set()
                values = set()
                while pending:
                    previous = pending.pop()
                    if previous in visited:
                        continue
                    visited.add(previous)
                    self.steps += 1
                    if self.steps > LIMIT:
                        self.fail('dialog-analysis-limit', index)
                    if self.writes(previous, key):
                        values.update(self.transfer(previous, key))
                    elif previous == 0:
                        values.update(self.resolve(0, key))
                    else:
                        pending.extend(self.predecessors[previous])
                result = frozenset(values or (UNKNOWN,))
            self.cache[cache_key] = result
            return result
        finally:
            self.active.remove(cache_key)

    def reg(self, index, name):
        values = self.resolve(index, ('reg', register(name)))
        if name.startswith('e') or (name.startswith('r') and name.endswith('d')):
            return frozenset(dword(value) for value in values)
        return values

    def memory(self, index, position, size):
        return self.resolve(index, ('memory', position, size))

    def writes(self, index, key):
        item = self.instructions[index]
        if key[0] == 'reg':
            if item.mnemonic == 'call':
                return key[1] in VOLATILE
            return key[1] in {register(item.reg_name(reg)) for reg in item.regs_access()[1]}
        if item.mnemonic == 'call':
            for name in ARGUMENTS:
                for address in self.reg(index, name):
                    if isinstance(address, tuple) and address[0] == 'stack':
                        if key[1] <= address[1] < key[1]+key[2]:
                            return True
                        if any(record <= address[1] < record+24 and record < key[1]+key[2] and key[1] < record+24
                               for record in self.records):
                            return True
        for operand in item.operands:
            if operand.type != X86_OP_MEM or not operand.access & 2:
                continue
            for address in self.evaluate(index, operand, address=True):
                if address == UNKNOWN:
                    if self.shadow:
                        self.assumptions.add((index, item.operands.index(operand)))
                        continue
                    if self.pointer_flow is None:
                        self.pointer_flow = Flow(self.image, self.bounds, self.text_operations, shadow=True)
                    addresses = self.pointer_flow.evaluate(index, operand, address=True)
                    if addresses and all(outside_frame(value) for value in addresses):
                        continue
                    return True
                if isinstance(address, tuple) and address[0] == 'stack':
                    if address[1] < key[1]+key[2] and key[1] < address[1]+operand.size:
                        return True
        return False

    def transfer(self, index, key):
        item = self.instructions[index]
        operands = item.operands
        if key[0] == 'memory':
            if item.mnemonic == 'call':
                if operands[0].type == X86_OP_IMM:
                    target = operands[0].imm
                    try:
                        start, end = self.image.function(target)
                    except Inconclusive:
                        return frozenset((UNKNOWN,))
                    if target == self.image.base+start:
                        summary = text_operation_fingerprint(self.image, target)
                        for specification in self.text_operations:
                            if summary == specification['Fingerprint']:
                                for argument_index in specification['ReadArguments']:
                                    if self.reg(index, ARGUMENTS[argument_index]) == frozenset((('stack', key[1]),)):
                                        return self.memory(index, key[1], key[2])
                                argument = ARGUMENTS[specification['Argument']]
                                if self.reg(index, argument) == frozenset((('stack', key[1]),)):
                                    previous = self.memory(index, key[1], key[2])
                                    if specification['Effect'] == 'read':
                                        return previous
                                    incoming_text = all(isinstance(value, tuple) and value[0] == 'incoming' and value[2] == 8
                                                        for value in previous)
                                    if key[2] == 8 and (text_storage(previous) or (previous and incoming_text)):
                                        return frozenset((('text-storage',),))
                return frozenset((UNKNOWN,))
            for operand in operands:
                if operand.type != X86_OP_MEM or not operand.access & 2:
                    continue
                addresses = self.evaluate(index, operand, address=True)
                if UNKNOWN in addresses:
                    return frozenset((UNKNOWN,))
                for address in addresses:
                    if not isinstance(address, tuple) or address[0] != 'stack':
                        continue
                    start, size = address[1], operand.size
                    if start < key[1]+key[2] and key[1] < start+size:
                        if item.mnemonic == 'mov' and start == key[1] and size == key[2] and len(addresses) == 1:
                            return self.evaluate(index, operands[1])
                        return frozenset((UNKNOWN,))
            return self.resolve(index, key)
        values = self.transfer_register(index, key[1])
        if operands and operands[0].type == X86_OP_REG and register(item.reg_name(operands[0].reg)) == key[1]:
            if operands[0].size < 4:
                return frozenset((UNKNOWN,))
            if operands[0].size == 4:
                return frozenset(dword(value) for value in values)
        return values

    def transfer_register(self, index, name):
        item = self.instructions[index]
        operands = item.operands
        writes = {register(item.reg_name(reg)) for reg in item.regs_access()[1]}
        if item.mnemonic == 'call':
            if name == 'rax':
                if operands[0].type == X86_OP_IMM and self.preserves_rax(operands[0].imm):
                    return self.reg(index, name)
                return frozenset((('return', item.address),))
            if name in VOLATILE:
                return frozenset((UNKNOWN,))
        if name not in writes:
            return self.reg(index, name)
        if name == 'rsp' and item.mnemonic in ('push', 'pop'):
            return frozenset(offset(value, -8 if item.mnemonic == 'push' else 8) for value in self.reg(index, name))
        if not operands or operands[0].type != X86_OP_REG or register(item.reg_name(operands[0].reg)) != name:
            return frozenset((UNKNOWN,))
        if item.mnemonic in ('mov', 'movabs'):
            return self.evaluate(index, operands[1])
        if item.mnemonic == 'lea':
            return self.evaluate(index, operands[1], address=True)
        if item.mnemonic in ('xor', 'sub') and operands[1].type == X86_OP_REG and operands[0].reg == operands[1].reg:
            return frozenset((0,))
        if item.mnemonic in ('add', 'sub'):
            amounts = self.evaluate(index, operands[1])
            if all(isinstance(value, int) for value in amounts):
                sign = -1 if item.mnemonic == 'sub' else 1
                return frozenset(offset(value, amount*sign) for value in self.reg(index, name) for amount in amounts)
        if item.mnemonic == 'cmovns' and index and self.instructions[index-1].mnemonic == 'test':
            test = self.instructions[index-1]
            if len(test.operands) == 2 and test.operands[0].type == X86_OP_REG and test.operands[0].reg == test.operands[1].reg:
                source = self.evaluate(index, operands[1])
                tested = self.evaluate(index-1, test.operands[0])
                if source == tested and self.reg(index, name) == frozenset((0,)):
                    return frozenset(('nonnegative', value) for value in source)
        return frozenset((UNKNOWN,))

    @functools.lru_cache(maxsize=128)
    def preserves_rax(self, address):
        try:
            start, end = self.image.function(address)
        except Inconclusive:
            return False
        if address != self.image.base+start or end-start > 512:
            return False
        instructions = list(self.image.md.disasm(self.image.pe.get_data(start, end-start), address))
        return (bool(instructions) and instructions[-1].mnemonic == 'ret'
                and sum(item.size for item in instructions) == end-start
                and all(item.mnemonic != 'call' and 'rax' not in {register(item.reg_name(reg)) for reg in item.regs_access()[1]}
                        and (not item.group(CS_GRP_JUMP) or (item.operands[0].type == X86_OP_IMM
                             and address <= item.operands[0].imm < self.image.base+end)) for item in instructions))

    def one(self, values, index, reason):
        if len(values) != 1 or UNKNOWN in values:
            self.fail(reason, index)
        return next(iter(values))

    def verify_aliases(self):
        if self.pointer_flow is None:
            return
        # Discharge every skipped store against initialized storage outside this stack frame.
        checked = set()
        while checked != self.pointer_flow.assumptions:
            for index, operand in self.pointer_flow.assumptions-checked:
                checked.add((index, operand))
                addresses = self.pointer_flow.evaluate(index, self.instructions[index].operands[operand], address=True)
                if not addresses or not all(outside_frame(value) for value in addresses):
                    self.fail('dialog-memory-alias-unresolved', index)

    def callback(self, index):
        value = self.one(self.reg(index, 'r9'), index, 'dialog-callback-unresolved')
        if not isinstance(value, tuple) or value[0] != 'address' or not self.image.executable(value[1]):
            self.fail('dialog-callback-outside-host', index)
        if self.image.function(value[1])[0]+self.image.base != value[1]:
            self.fail('dialog-callback-unresolved', index)

    def return_use(self, index):
        for item in self.instructions[index+1:index+17]:
            reads, writes = ({register(item.reg_name(reg)) for reg in group} for group in item.regs_access())
            if 'rax' in reads:
                if item.mnemonic in ('test', 'cmp') and item.operands[0].type == X86_OP_REG:
                    second = item.operands[1]
                    if ((item.mnemonic == 'test' and second.type == X86_OP_REG and second.reg == item.operands[0].reg)
                            or (item.mnemonic == 'cmp' and second.type == X86_OP_IMM and second.imm == 0)):
                        return 'zero-test'
                self.fail('dialog-return-use-unresolved', index)
            if 'rax' in writes or item.mnemonic == 'call':
                return 'discarded'
            if item.mnemonic == 'ret' or item.group(CS_GRP_JUMP):
                self.fail('dialog-return-use-unresolved', index)
        self.fail('dialog-return-use-unresolved', index)


def extract(image, resources, text_operations=()):
    flows = {}
    direct = collections.defaultdict(list)
    sites = []
    for bounds in image.functions:
        start, end = bounds
        instructions = list(image.md.disasm(image.pe.get_data(start, end-start), image.base+start))
        candidates = []
        for index, item in enumerate(instructions):
            if item.mnemonic == 'call' and item.operands[0].type == X86_OP_IMM:
                direct[item.operands[0].imm].append((bounds, index))
            if imported(image, item) == 'DialogBoxParamW':
                candidates.append(index)
        if candidates:
            flow = Flow(image, bounds, text_operations)
            flows[bounds] = flow
            for index in candidates:
                template = flow.one(flow.reg(index, 'rdx'), index, 'dialog-template-unresolved')
                if template in (0xc3, 0x13bf):
                    sites.append((bounds, flow, index, template))
    roles = resource_roles(resources, image.version)
    counts = collections.Counter()
    module = None
    details = []
    for bounds, flow, index, template in sites:
        flow.callback(index)
        resource = flow.one(flow.reg(index, 'rcx'), index, 'dialog-resource-module-unresolved')
        if not isinstance(resource, tuple) or resource[0] != 'global' or resource[2] != 8:
            flow.fail('dialog-resource-module-unresolved', index)
        if module is not None and resource != module:
            flow.fail('dialog-resource-module-changed', index)
        module = resource
        usage = flow.return_use(index)
        if template == 0x13bf:
            kind = 'offer'
        else:
            stack = flow.one(flow.reg(index, 'rsp'), index, 'dialog-stack-unresolved')
            parameter = flow.one(flow.memory(index, stack[1]+32, 8), index, 'dialog-record-unresolved')
            if not isinstance(parameter, tuple) or parameter[0] != 'stack':
                flow.fail('dialog-record-unresolved', index)
            bodies = flow.memory(index, parameter[1], 4)
            if bodies == frozenset((UNKNOWN,)) and text_storage(flow.memory(index, parameter[1], 8)):
                counts['text-dialog'] += 1
                details.append({'Template':template, 'Role':'text-dialog', 'Call':hex(flow.instructions[index].address), 'ReturnUse':usage})
                continue
            if parameter[1] not in flow.records:
                flow.records.add(parameter[1])
                flow.cache.clear()
            body = flow.one(flow.memory(index, parameter[1], 4), index, 'dialog-body-unresolved')
            if body == ('argument', 2):
                text = flow.one(flow.memory(index, parameter[1]+8, 8), index, 'dialog-text-layout-changed')
                delay = flow.one(flow.memory(index, parameter[1]+16, 4), index, 'dialog-delay-layout-changed')
                if not isinstance(text, tuple) or text[0] != 'offset' or text[2] != 24 or text[1][0] != 'return':
                    flow.fail('dialog-text-layout-changed', index)
                if delay != ('nonnegative', ('argument', 3)):
                    flow.fail('dialog-delay-layout-changed', index)
                for caller_bounds, caller_index in direct[image.base+bounds[0]]:
                    if caller_bounds not in flows:
                        flows[caller_bounds] = Flow(image, caller_bounds, text_operations)
                    caller = flows[caller_bounds]
                    value = caller.one(caller.reg(caller_index, 'r8'), caller_index, 'reminder-body-unresolved')
                    if value not in (0x291, 0x1ce):
                        caller.fail('reminder-body-role-changed', caller_index)
                    counts['reminder' if value == 0x291 else 'feature'] += 1
                kind = 'reminder-helper'
            elif body == 0x1ce:
                kind = 'feature-dialog'
            else:
                flow.fail('dialog-body-role-changed', index)
        counts[kind] += 1
        details.append({'Template':template, 'Role':kind, 'Call':hex(flow.instructions[index].address), 'ReturnUse':usage})
    if not all(counts[role] for role in ('offer', 'reminder-helper', 'reminder', 'feature')):
        raise Inconclusive('required-dialog-role-missing')
    for flow in flows.values():
        flow.verify_aliases()
    return {'Resources':roles, 'Counts':dict(counts), 'Dialogs':details}
