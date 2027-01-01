"""Lecture 10 lab: a real TCP key server and eight independently keyed client processes."""
import copy
import hmac
import secrets
from collections import deque
from datetime import time as day_time
from cryptography.exceptions import InvalidTag
if __package__:
    from .core import Cluster, Engine, LabError, Worker
    from .crypto import fresh, fingerprint, encrypt, decrypt
else:
    from core import Cluster, Engine, LabError, Worker
    from crypto import fresh, fingerprint, encrypt, decrypt

CAPACITY = 8
MEMBERS = [f'C{i}' for i in range(1, CAPACITY + 1)]
ROLES = {member: 'Publisher' if member == 'C1' else 'Subscriber' for member in MEMBERS}


def leaf(member):
    return CAPACITY + MEMBERS.index(member)


def path_to_root(node):
    result = []
    while node:
        result.append(node)
        node //= 2
    return result


def contains(node, member):
    return node in path_to_root(leaf(member))


def policy(role, action, clock):
    """Lab time is explicitly supplied by a simulation clock, not a client claim of identity."""
    if not isinstance(clock, str) or len(clock) != 5 or clock[2] != ':':
        raise LabError('Giờ mô phỏng phải có dạng HH:MM.')
    try:
        hour, minute = map(int, clock.split(':'))
        moment = day_time(hour, minute)
    except ValueError as exc:
        raise LabError('Giờ không hợp lệ; dùng 00:00–23:59.') from exc
    checks = dict(subject_role=role == 'Publisher', action=action == 'PUBLISH',
                  time=day_time(8, 0) <= moment <= day_time(18, 0))
    return dict(allowed=all(checks.values()), checks=checks, subject_role=role,
                action=action, simulation_time=clock,
                rule="Role == Publisher AND Action == PUBLISH AND 08:00 <= Time <= 18:00")


class GroupWorker(Worker):
    def __init__(self, *args, tokens=None, token=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.controller = self.actor == 'KEY_SERVER'
        self.tokens = tokens or {}
        self.token = token
        self.keys = {}
        self.active = set() if self.controller else False
        self.initialized = False
        self.rekey_id = 0
        self.message_id = 0
        self.last_rekey = {}
        self.packets = deque(maxlen=40)
        self.received = deque(maxlen=30)
        self.rejected = 0
        self.abac_last = {}

    def state(self):
        # Never expose raw KEKs, group keys or enrollment credentials to the web.
        if self.controller:
            tree = []
            changed = self.last_rekey.get('changed_nodes', [])
            for node in range(1, 2 * CAPACITY):
                entry = self.keys.get(node)
                member = MEMBERS[node-CAPACITY] if node >= CAPACITY else None
                tree.append(dict(id=node, label='K_root' if node == 1 else f'K{node}',
                                 member=member, active=any(contains(node, m) for m in self.active),
                                 epoch=entry['epoch'] if entry else None,
                                 fingerprint=fingerprint(entry) if entry else None,
                                 changed=node in changed))
            return dict(role='Key Server', capacity=CAPACITY, height=3, initialized=self.initialized,
                        members=sorted(self.active), tree=tree, root_epoch=self.keys.get(1, {}).get('epoch'),
                        root_fingerprint=fingerprint(self.keys[1]) if 1 in self.keys else None,
                        last_rekey=self.last_rekey, abac=self.abac_last,
                        packet_count=len(self.packets), last_packet=self.packets[-1] if self.packets else None)
        return dict(role=ROLES[self.actor], member_active=self.active,
                    leaf_id=leaf(self.actor), key_count=len(self.keys),
                    keys=[dict(node_id=n, epoch=e['epoch'], fingerprint=fingerprint(e))
                          for n, e in sorted(self.keys.items())],
                    root_epoch=self.keys.get(1, {}).get('epoch'),
                    root_fingerprint=fingerprint(self.keys[1]) if 1 in self.keys else None,
                    received=list(self.received), rejected=self.rejected)

    def authenticate(self, data):
        member = data.get('member')
        token = data.get('token')
        if member not in MEMBERS or not isinstance(token, str) or not hmac.compare_digest(self.tokens[member], token):
            raise LabError('Sai credential của thành viên; không tin Role do client tự khai.')
        return member

    def notify(self, operation, **data):
        replies = {}
        for member in MEMBERS:
            try:
                replies[member] = self.call(member, operation, **data)
            except LabError as exc:
                replies[member] = dict(transport_error=str(exc))
                self.event('DELIVERY_FAILED', f'{member}: {operation} chưa ACK')
        return replies

    def initialize(self):
        if self.initialized:
            return dict(message='Nhóm đã khởi tạo; giữ nguyên khóa hiện hành.', members=sorted(self.active))
        self.keys = {node: fresh() for node in range(1, 2 * CAPACITY)}
        self.active = set(MEMBERS[:-1])
        # Trusted out-of-band provisioning for the demo's initial membership.
        for member in MEMBERS:
            initial_keys = {str(n): self.keys[n] for n in path_to_root(leaf(member))} if member in self.active else {}
            self.call(member, 'INSTALL', keys=initial_keys, active=member in self.active)
        self.initialized = True
        self.event('INIT', 'LKH: capacity N=8, h=3; C1–C7 trong nhóm, C8 chờ Join')
        return dict(message='Đã chạy Key Server + 8 client TCP. C1–C7 có 4 khóa/client; C8 chưa có khóa.',
                    members=sorted(self.active), capacity=8, height=3)

    def wrap(self, target, under, entry, kind, payload=None):
        header = dict(type=kind, rekey_id=self.rekey_id, target=target,
                      under=under, under_epoch=entry['epoch'])
        body = payload or {'keys': {str(target): self.keys[target]}}
        return encrypt(entry, body, header)

    def rekey(self, member, joining):
        if not self.initialized:
            raise LabError('Khởi động nhóm trước.')
        if joining == (member in self.active):
            raise LabError(f'{member} đã trong nhóm.' if joining else f'{member} chưa trong nhóm.')
        previous = set(self.active)
        member_leaf = leaf(member)
        ancestors = path_to_root(member_leaf)[1:]  # bottom-up parent, grandparent, root
        old_keys = copy.deepcopy(self.keys)
        self.rekey_id += 1
        changed = ancestors[:]
        if joining:
            self.active.add(member)
            # Rejoining must replace the individual leaf key too.
            self.keys[member_leaf] = fresh(self.keys[member_leaf]['epoch'] + 1)
            self.call(member, 'INSTALL', keys={str(member_leaf): self.keys[member_leaf]}, active=True)
            changed.append(member_leaf)
        else:
            self.active.remove(member)
            self.call(member, 'MARK_LEFT')
        for node in ancestors:
            self.keys[node] = fresh(self.keys[node]['epoch'] + 1)
        blocks = []
        if joining:
            # Existing holders obtain each new ancestor under its OLD key.
            # New member has none of these old KEKs, so cannot recover old root keys.
            for node in ancestors:
                if any(contains(node, m) for m in previous):
                    blocks.append(self.wrap(node, node, old_keys[node], 'JOIN'))
            # Newcomer path bundle is encrypted under its freshly provisioned leaf key.
            blocks.append(self.wrap(member_leaf, member_leaf, self.keys[member_leaf], 'JOIN_BOOTSTRAP',
                                    {'keys': {str(n): self.keys[n] for n in ancestors}}))
        else:
            # Encrypt bottom-up under CURRENT children, skipping branches with no survivors.
            # A leaver knows old ancestors; none of those old ancestors wraps a fresh key.
            for node in ancestors:
                for child in (2 * node, 2 * node + 1):
                    if any(contains(child, m) for m in self.active):
                        blocks.append(self.wrap(node, child, self.keys[child], 'LEAVE'))
        for block in blocks:
            header = block['header']
            self.event('REKEY_BLOCK',
                       f'{header["type"]}: target K{header["target"]} được bọc dưới K{header["under"]} epoch {header["under_epoch"]}',
                       header=header)
        replies = self.notify('REKEY', blocks=blocks, active_members=sorted(self.active))
        group_blocks = sum(b['header']['type'] != 'JOIN_BOOTSTRAP' for b in blocks)
        self.last_rekey = dict(operation='JOIN' if joining else 'LEAVE', member=member,
                              changed_nodes=changed, encrypted_blocks=len(blocks),
                              group_rekey_blocks=group_blocks, bootstrap_blocks=len(blocks)-group_blocks,
                              height=3, leave_bound=6, root_epoch=self.keys[1]['epoch'],
                              blocks=blocks, acknowledgements=replies)
        self.event('JOIN_REKEY' if joining else 'LEAVE_REKEY',
                   f'{member}: {group_blocks} rekey blocks + {len(blocks)-group_blocks} bootstrap; root epoch={self.keys[1]["epoch"]}',
                   changed_nodes=changed, encrypted_blocks=len(blocks))
        # A failed delivery leaves that client stale; future decrypt attempts fail closed.
        return self.last_rekey

    def multicast(self, member, message, action, clock):
        if not self.initialized or member not in self.active:
            raise LabError('Chỉ thành viên hiện hành được yêu cầu multicast.')
        if not isinstance(message, str) or not 1 <= len(message) <= 2000:
            raise LabError('Nội dung phải có 1–2000 ký tự.')
        decision = policy(ROLES[member], action, clock)
        decision['subject'] = member
        self.abac_last = decision
        self.event('ABAC_ALLOW' if decision['allowed'] else 'ABAC_DENY',
                   f'{member} Role={ROLES[member]}, Action={action}, Time={clock}: '
                   + ('ALLOW' if decision['allowed'] else 'DENY'), **decision)
        if not decision['allowed']:
            return dict(delivered=False, rejected=True, decision=decision,
                        message='ABAC từ chối: cần Publisher, PUBLISH và 08:00–18:00.')
        self.message_id += 1
        header = dict(type='MULTICAST', message_id=self.message_id, root_epoch=self.keys[1]['epoch'],
                      sender=member, algorithm='AES-256-GCM')
        packet = encrypt(self.keys[1], {'message': message, 'sender': member}, header)
        self.packets.append(packet)
        # Send ONE ciphertext to every listener, even the leaver: demonstrate crypto rejection.
        replies = self.notify('DELIVER', packet=packet)
        self.event('MULTICAST', f'M{self.message_id}: một ciphertext AES-256-GCM, root epoch={self.keys[1]["epoch"]}')
        return dict(delivered=True, decision=decision, packet=packet, receivers=replies)

    def receive_rekey(self, blocks, active_members):
        updated = []
        for block in blocks:
            header = block['header']
            current = self.keys.get(header['under'])
            if not current or current['epoch'] != header['under_epoch']:
                continue
            try:
                payload = decrypt(current, block)
            except (InvalidTag, ValueError):
                continue
            for node, entry in payload['keys'].items():
                node = int(node)
                # Each client stores only its own leaf-to-root path.
                if node in path_to_root(leaf(self.actor)):
                    self.keys[node] = entry
                    updated.append(node)
        self.active = self.actor in active_members
        if updated:
            self.event('REKEY_APPLIED', f'Giải mã các KEK mới {updated}; root epoch={self.keys.get(1, {}).get("epoch")}')
        return dict(updated_nodes=updated, root_epoch=self.keys.get(1, {}).get('epoch'))

    def receive_packet(self, packet, record):
        entry = self.keys.get(1)
        # Always attempt AES-GCM with held key, even if departed. No membership short circuit.
        try:
            if entry is None:
                raise InvalidTag()
            payload = decrypt(entry, packet)
        except (InvalidTag, ValueError):
            self.rejected += 1
            self.event('GCM_REJECT', f'Không giải mã được M{packet["header"].get("message_id")}: thiếu/sai root key hoặc gói bị sửa')
            return dict(decrypted=False, reason='AES-GCM authentication failed',
                        held_epoch=entry['epoch'] if entry else None,
                        packet_epoch=packet['header'].get('root_epoch'))
        result = dict(decrypted=True, message=payload['message'], sender=payload['sender'],
                      message_id=packet['header']['message_id'], root_epoch=packet['header']['root_epoch'])
        if record:
            self.received.append(result)
        self.event('DECRYPT_OK', f'M{result["message_id"]}: {payload["message"]}')
        return result

    def handle(self, op, data):
        # Client-originated request makes an RPC without holding the client's local lock.
        # Key server can thus call back to that client during rekey/delivery.
        if not self.controller and op in ('JOIN_REQUEST', 'LEAVE_REQUEST', 'PUBLISH'):
            command = {'JOIN_REQUEST':'JOIN', 'LEAVE_REQUEST':'LEAVE', 'PUBLISH':'MULTICAST'}[op]
            return self.call('KEY_SERVER', command, member=self.actor, token=self.token, **data)
        with self.lock:
            if self.controller:
                if op == 'INIT':
                    return self.initialize()
                if op in ('JOIN', 'LEAVE', 'MULTICAST'):
                    member = self.authenticate(data)
                    if op == 'JOIN':
                        return self.rekey(member, True)
                    if op == 'LEAVE':
                        return self.rekey(member, False)
                    return self.multicast(member, data.get('message'), data.get('action', 'PUBLISH'), data.get('clock', '10:00'))
                if op == 'PACKETS':
                    return dict(packets=list(self.packets))
            else:
                if op == 'INSTALL':
                    self.keys = {int(n): entry for n, entry in data['keys'].items()}
                    self.active = bool(data['active'])
                    self.event('PROVISION', f'Cấp khóa ban đầu qua kênh enrollment local: {len(self.keys)} khóa')
                    return dict(installed=True)
                if op == 'MARK_LEFT':
                    self.active = False
                    self.event('LEFT', 'Rời nhóm; cố tình giữ khóa cũ để kiểm tra bảo mật')
                    return dict(left=True)
                if op == 'REKEY':
                    return self.receive_rekey(data['blocks'], data['active_members'])
                if op in ('DELIVER', 'TRY_DECRYPT'):
                    return self.receive_packet(data['packet'], record=op == 'DELIVER')
            raise LabError('Operation không hợp lệ.')


class Lab(Engine):
    config = dict(number=10, title='Secure Group Multicast',
                  subtitle='LKH binary tree · AES-256-GCM · ABAC · 9 tiến trình TCP', port=5110,
                  scenarios=[['demo_join', 'Join · Không đọc được tin cũ'],
                             ['demo_leave', 'Leave · Không đọc được tin mới'],
                             ['demo_abac', 'ABAC · Kiểm tra quyền và giờ']],
                  fields=[dict(name='member', label='Thành viên', type='select', options=MEMBERS),
                          dict(name='clock', label='Giờ mô phỏng (HH:MM)', type='text', value='10:00'),
                          dict(name='action_name', label='Action ABAC', type='select', options=['PUBLISH', 'READ']),
                          dict(name='message', label='Nội dung multicast', type='text', value='Xin chào nhóm bảo mật!')],
                  actions=[['start', 'Khởi động nhóm'], ['join', 'Join'], ['leave', 'Leave'],
                           ['publish', 'Multicast'], ['old', 'Thử giải mã tin cũ'], ['tamper', 'Sửa ciphertext'],
                           ['reset', 'Reset']],
                  note='C1 = Publisher; C2–C8 = Subscriber. ABAC cho PUBLISH trong 08:00–18:00. Nhóm ban đầu C1–C7; C8 chờ Join. Giờ là đồng hồ mô phỏng để bạn thử policy.')

    def __init__(self):
        super().__init__()
        self.reset()

    def reset(self):
        self.close()
        tokens = {member: secrets.token_hex(32) for member in MEMBERS}
        kwargs = {'KEY_SERVER': {'tokens': tokens}}
        kwargs.update({m: {'token': tokens[m]} for m in MEMBERS})
        self.cluster = Cluster(GroupWorker, ['KEY_SERVER'] + MEMBERS, kwargs)
        self.events.clear()
        self.last = {}
        self.links = []

    def start(self):
        self.cluster.start_all()
        return self.cluster.call('KEY_SERVER', 'INIT', timeout=20)

    def publish(self, member='C1', message='Xin chào nhóm!', clock='10:00', action='PUBLISH'):
        return self.cluster.call(member, 'PUBLISH', message=message, clock=clock, action=action, timeout=20)

    def action(self, action, data):
        if action == 'reset':
            self.reset()
            return dict(message='Đã dừng tiến trình, xóa khóa và dữ liệu RAM. Bấm Khởi động nhóm.')
        if action == 'start':
            return self.start()
        if action in ('demo_join', 'demo_leave', 'demo_abac'):
            self.reset()
            self.start()
            if action == 'demo_join':
                old_packet = self.publish(message='Tin trước khi C8 gia nhập')['packet']
                rekey = self.cluster.call('C8', 'JOIN_REQUEST', timeout=20)
                old = self.cluster.call('C8', 'TRY_DECRYPT', packet=old_packet)
                new = self.publish(message='Tin mới sau khi C8 gia nhập')
                return dict(message='C8 có khóa mới nên đọc tin mới; AES-GCM từ chối giải mã tin trước Join.',
                            rekey=rekey, old_message_attempt=old, new_message_receivers=new['receivers'])
            if action == 'demo_leave':
                self.cluster.call('C8', 'JOIN_REQUEST', timeout=20)
                self.publish(message='Tin trước khi C7 rời nhóm')
                rekey = self.cluster.call('C7', 'LEAVE_REQUEST', timeout=20)
                new = self.publish(message='Tin mới sau khi C7 rời nhóm')
                return dict(message='C7 vẫn giữ khóa cũ nhưng không giải mã được tin mới; các thành viên còn lại giải mã thành công.',
                            rekey=rekey, departed_attempt=new['receivers']['C7'], receivers=new['receivers'])
            denied_role = self.publish('C2', 'Subscriber thử gửi')
            denied_time = self.publish(clock='19:00')
            denied_action = self.publish(action='READ')
            allowed = self.publish(clock='10:00')
            return dict(message='ABAC đã kiểm tra Subject, Action, Time; chỉ Publisher + PUBLISH + đúng giờ được gửi.',
                        wrong_role=denied_role['decision'], outside_time=denied_time['decision'],
                        wrong_action=denied_action['decision'], allowed=allowed['decision'])
        member = data.get('member', 'C1')
        if not isinstance(member, str) or member not in MEMBERS:
            raise LabError('Chọn thành viên C1–C8.')
        if action in ('join', 'leave'):
            return self.cluster.call(member, 'JOIN_REQUEST' if action == 'join' else 'LEAVE_REQUEST', timeout=20)
        if action == 'publish':
            return self.publish(member, data.get('message', 'Xin chào nhóm!'), data.get('clock', '10:00'),
                                data.get('action_name', 'PUBLISH'))
        if action in ('old', 'tamper'):
            packets = self.cluster.call('KEY_SERVER', 'PACKETS')['packets']
            if not packets:
                raise LabError('Cần gửi ít nhất một tin multicast trước.')
            packet = copy.deepcopy(packets[0] if action == 'old' else packets[-1])
            if action == 'tamper':
                import base64
                raw = bytearray(base64.b64decode(packet['ciphertext_and_tag']))
                raw[0] ^= 1
                packet['ciphertext_and_tag'] = base64.b64encode(raw).decode()
            result = self.cluster.call(member, 'TRY_DECRYPT', packet=packet)
            return dict(member=member, attempt=result, packet=packet,
                        message='Đã thử giải mã bằng root key client đang giữ; xem kết quả AES-GCM.')
        raise LabError('Thao tác không hợp lệ.')

    def snapshot(self):
        result = super().snapshot()
        server = next((node['detail'] for node in result['nodes'] if node['id'] == 'KEY_SERVER'), {})
        result['tree'] = server.get('tree', [])
        result['group'] = dict(members=server.get('members', []), root_epoch=server.get('root_epoch'),
                               last_rekey=server.get('last_rekey', {}), abac=server.get('abac', {}))
        for node in result['nodes']:
            if node['id'] != 'KEY_SERVER':
                # Membership is authoritative at the key server; online != group member.
                node['detail']['member_active'] = node['id'] in server.get('members', [])
        return result
