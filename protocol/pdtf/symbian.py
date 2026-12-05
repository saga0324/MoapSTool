from common.textlog import write_report
from common.io import console, read_metadata, write_metadata, invalidate_metadata
from collections import deque
from contextlib import redirect_stdout
import hashlib
import math
from pathlib import Path
from types import SimpleNamespace
import sys
import time
import protocol.shtestmode.entry as probe
import protocol.shtestmode.pdtf_codec as codec
from crypto.misty1 import FormatError
from protocol.logging import ToolLog
from protocol.makercmd.profiles import PROTOCOLS as FUJITSU_PROTOCOLS, G3_USB_PROTOCOLS
from crypto.models import DEFAULT_ID, device_name
from common.cli import require_usb_ids
from common.progress import bar
from function.symbian_archive import PROTOCOL, validate_plan

REBOOT_SETTLE_SECONDS = 60


def validate_protocol(args):
    vendor = getattr(args, 'vendor', None)
    protocol = getattr(args, 'protocol', None)
    if isinstance(protocol, str):
        protocol = protocol.upper()
    if vendor == 'fujitsu':
        if protocol not in FUJITSU_PROTOCOLS:
            raise FormatError('Fujitsu PDTF requires --protocol G1|G2|G3|G4|G5')
        return protocol
    if protocol is None:
        protocol = 'G5'
    if vendor == 'sharp':
        if protocol not in ('G4', 'G5'):
            raise FormatError('Sharp PDTF supports --protocol G4|G5')
        return protocol
    if protocol not in FUJITSU_PROTOCOLS:
        raise FormatError('unsupported PDTF protocol')
    return protocol


def uses_g3_protocol(args):
    protocol = validate_protocol(args)
    vendor = getattr(args, 'vendor', None)
    if vendor == 'fujitsu':
        return protocol in G3_USB_PROTOCOLS
    if vendor is None:
        return protocol == 'G3'
    return False


def uses_sharp_g4(args):
    return getattr(args, 'vendor', None) == 'sharp' and validate_protocol(args) == 'G4'


def max_id_length(args):
    protocol = validate_protocol(args)
    return codec.G3_MAX_ID if protocol in ('G1', 'G2', 'G3', 'G4') else 255


def resolve_backup_selector(args):
    select = list(getattr(args, 'select', None) or [])
    select_list = getattr(args, 'select_list', None)
    selector_file = getattr(args, 'selector_file', None)
    if selector_file is not None and (select or select_list is not None):
        raise FormatError('--selector-file cannot be combined with --select or --select-list')
    if selector_file is not None:
        return codec.encode_selector_file(selector_file), True, f'handset-file:{selector_file.strip()}'
    items = list(select)
    if select_list is not None:
        file_items = [line.strip() for line in Path(select_list).read_text(encoding='utf-8').splitlines() if line.strip()]
        if not file_items and not items:
            raise FormatError('selector list file must contain at least one path')
        items.extend(file_items)
    if items:
        return codec.encode_selector_items(items), False, f'inline:{len(items)}'
    return b'\r\n', False, 'firmware-default-manifests'


def settle(label,seconds=REBOOT_SETTLE_SECONDS):
    with bar(total=seconds, desc=label, unit='s', leave=False) as progress:
        for remaining in range(seconds,0,-10):
            step = min(10,remaining)
            time.sleep(step)
            progress.update(step)


class Log(ToolLog):
    def artifact(self,name,raw):
        return self.save(name,raw)
    def chunk(self,name,raw):
        return self.append(name,raw)


class Session:
    def __init__(self,args,log):
        self.args,self.log = args,log
        self.usb = None
        self.pending = deque()
        self.decoder = probe.Decoder()

    def __enter__(self):
        require_usb_ids(self.args)
        validate_protocol(self.args)
        core,util,backend = probe.backend()
        devices = list(core.find(find_all=True,backend=backend,idVendor=self.args.vid,idProduct=self.args.pid))
        if len(devices) != 1:
            raise FormatError(f'expected one matching handset; found {len(devices)}')
        args = probe.parser().parse_args(['listen','--vid',hex(self.args.vid),'--pid',hex(self.args.pid),
                                         '--interface',str(self.args.interface),
                                         '--set-configuration','1','--timeout',str(self.args.timeout)])
        self.usb = probe.USB(devices[0],util,args,self.log)
        try:
            config = self.usb.configure()
            if uses_sharp_g4(self.args):
                selected = probe.select_transport(config, self.args.interface, normal=True, model=0)
                self.usb.claim(selected)
                self.usb.negotiate(selected, cleanup=True, allow_closed=True)
                self.usb.negotiate(selected, mode=1)
                options = SimpleNamespace(cdc_lines=True, at_command=['AT'],
                                          at_link_mode=1, at_response_seconds=3)
                probe.at_session(self.usb, selected, options, self.log, {})
                self.usb.negotiate(selected, cleanup=True, allow_closed=True)
                self.usb.negotiate(selected, mode=0xc0)
                self.selected = selected
                return self
            if uses_g3_protocol(self.args):
                return self.open_g3(config)
            candidates = [self.args.interface]
            for (number, alternate), row in config['interfaces'].items():
                if alternate or number in candidates or row['class'] != 2 or not row['union']:
                    continue
                try:
                    probe.select_transport(config, number)
                except probe.ProbeError:
                    continue
                candidates.append(number)
            last_sentinel = None
            for number in candidates:
                try:
                    selected = probe.select_transport(config,number)
                    selected['notify'] = probe.endpoint(config['interfaces'][(selected['control'],0)],3,True)
                    self.usb.claim(selected)
                    self.usb.drain(selected['notify'])
                    self.usb.control(0x41,0x60,1,selected['control'],b'',f'activate-post-entry-acm-if{number}')
                    self.usb.ack(selected['notify'],selected['control'],{1},f'activate-post-entry-acm-if{number}')
                    self.selected = selected
                    self.args.interface = number
                    self.usb.cdc_lines(selected['control'])
                    if number != candidates[0]:
                        self.log.add('post_entry_acm_fallback',requested_interface=candidates[0],selected_interface=number)
                    return self
                except probe.AckError as exc:
                    if exc.mode == 0xff:
                        last_sentinel = exc
                        self.log.add('post_entry_acm_no_link',interface=number,result=exc.result,mode=exc.mode)
                        self.usb.close()
                        continue
                    raise
            if last_sentinel is not None:
                raise last_sentinel
            raise FormatError('no usable post-entry PDTF ACM interface')
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def open_g3(self,config):
        if self.args.interface != 0:
            raise FormatError('Fujitsu G3/G4 PDTF uses control interface 0')
        primary = probe.select_transport(config,0)
        primary['notify'] = probe.endpoint(config['interfaces'][(0,0)],3,True)
        second = next((probe.select_transport(config,n) for (n,alt),row in config['interfaces'].items()
                       if not alt and n != 0 and 0x60 in row['modes'].get(0,[]) and row['union']),None)
        if second is None:
            raise FormatError('Fujitsu G3/G4 secondary mode60 channel is missing')
        second['notify'] = probe.endpoint(config['interfaces'][(second['control'],0)],3,True)
        self.usb.claim(primary)
        self.usb.negotiate(primary,cleanup=True,allow_closed=True)
        self.usb.negotiate(primary,mode=1)
        self.usb.cdc_lines(0)
        settle('Waiting for G3/G4 reboot and line initialization')
        self.usb.write(primary['bulk_out'],codec.host_wire(codec.mode_info()))
        raw = self.usb.read(primary['bulk_in'],timeout=500)
        self.collect_startup_probe(raw,'mode01')
        settle('Waiting for G3/G4 first channel handoff',25)
        self.usb.claim(second)
        self.usb.negotiate(second,cleanup=True,allow_closed=True)
        self.usb.negotiate(second,mode=0x60)
        self.usb.write(second['bulk_out'],codec.host_wire(codec.mode_info()))
        self.collect_startup_probe(self.usb.read(second['bulk_in'],timeout=500),'mode60')
        settle('Waiting for G3/G4 second channel handoff',40)
        self.usb.negotiate(primary,cleanup=True,allow_closed=True)
        self.usb.negotiate(primary,mode=0xc0)
        self.selected = primary
        self.log.add('post_entry_mcpc_c0',interface=0,secondary_interface=second['control'])
        return self

    def collect_startup_probe(self,raw,channel):
        decoder = probe.Decoder()
        for packet in decoder.feed(raw):
            if packet['route_hex'] == probe.DEVICE_ROUTE.hex():
                self.pending.append(packet)
            else:
                self.log.add('startup_probe_echo',channel=channel,**packet)
        if decoder.errors or decoder.buf:
            raise FormatError('malformed or incomplete G3/G4 startup probe response')

    def __exit__(self,*exc):
        if self.usb is not None:
            self.usb.close()
            self.usb = None

    def send(self,body):
        self.usb.write(self.selected['bulk_out'],codec.host_wire(body))

    def next(self,seconds):
        deadline = time.monotonic()+seconds
        while time.monotonic() < deadline:
            if self.pending:
                p = self.pending.popleft()
                if p['route_hex'] == probe.DEVICE_ROUTE.hex():
                    return bytes.fromhex(p['payload_hex'])
                self.log.add('other_route',**p)
            else:
                self.pending.extend(self.decoder.feed(self.usb.read(self.selected['bulk_in'])))
                if self.decoder.errors:
                    raise FormatError('malformed Symbian wire frame')
        raise TimeoutError('Symbian application response timeout')

    def wait(self,kind,seconds=None):
        end = time.monotonic()+(seconds or self.args.response_timeout)
        while time.monotonic() < end:
            payload = self.next(max(.001,end-time.monotonic()))
            if (uses_sharp_g4(self.args) and payload[:2] == b'\xc6\x81'
                    and payload[2:].strip() in (b'ERR', b'NG', b'NG >')):
                raise FormatError('SH-08C Maker answered ModeInfo with '
                                  + payload[2:].decode('ascii').strip()
                                  + '; PDTF application is not ready')
            row = codec.decode_device(payload)
            if row['kind'].endswith('error') or row['kind'] == 'put-gap':
                raise FormatError('Symbian device rejected request: '+str(row))
            if row['kind'] == kind:
                return row
            self.log.add('other_reply',**{k:v for k,v in row.items() if k!='data'})
        raise TimeoutError('Symbian expected reply not received')

    def initialize(self,mode,identity):
        if uses_g3_protocol(self.args):
            try:
                self.wait('mode-change-zero')
            except TimeoutError as exc:
                raise FormatError('G3/G4 C0 activated, but PDTF startup C10100 was not received') from exc
        try:
            info = self.wait('mode-info',1)
        except TimeoutError:
            self.send(codec.mode_info())
            info = self.wait('mode-info')
        if info['mode_raw'] != mode:
            raise FormatError('handset is in a different PDTF direction')
        self.send(codec.set_id(identity, max_len=max_id_length(self.args)))
        self.wait('id-accepted')

    def finish(self):
        result = dict(request_attempted=True,request_written=False,finalize_reply_seen=False)
        try:
            self.send(codec.mode_change_zero())
            result['request_written'] = True
            self.wait('mode-change-zero')
            result['finalize_reply_seen'] = True
        except Exception as exc:
            result['error'] = repr(exc)
        self.log.add('session_finish',**result)
        return result


def enter(args,root,direction):
    g3 = uses_g3_protocol(args)
    sharp_g4 = uses_sharp_g4(args)
    if args.in_pdtf:
        return
    console('Requesting PDTF mode...', file=sys.stderr, flush=True)
    destination = Path(root)/('entry-'+str(time.time_ns()))
    command = ['enter','--vid',hex(args.vid),'--pid',hex(args.pid),'--interface',str(args.interface),
               '--set-configuration','1','--fresh-session','--switch-pdtf',
               '--listen-seconds',str(args.entry_wait), '--request',direction,
               '--output',str(destination)]
    if sharp_g4:
        command.extend(['--preflight-at', '--require-preparation', '--switch-selector', '0x81'])
        if direction == 'export':
            command.append('--preflight-status')
    elif g3:
        command.append('--preflight-at')
    else:
        command.extend(['--switch-after-seconds','7'])
    result = {}
    if args.verbose:
        code = probe.main(command, result_sink=result)
    else:
        Path(root).mkdir(parents=True,exist_ok=True)
        with (Path(root)/'entry-console.log').open('w',encoding='utf-8') as out,redirect_stdout(out):
            code = probe.main(command, result_sink=result)
    if code or not result.get('mode_switch_written') or not result.get('usb_reappearance_seen'):
        raise FormatError('PDTF entry/re-enumeration was not confirmed; see entry capture')
    if not g3:
        settle('USB reconnected. Startup wait')


def finish_existing(args,root=None):
    validate_protocol(args)
    if root is not None:
        root = Path(root)
        root.mkdir(parents=True,exist_ok=True)
    log = Log(root,save_log=args.savelog,verbose=args.verbose,capture=root is not None)
    with Session(args,log) as session:
        result = session.finish()
    if root is not None:
        write_report(root/'result.log',result)
    return result


def finish_transfer(session,result):
    console('Exiting PDTF after transfer...', file=sys.stderr, flush=True)
    result['exit'] = session.finish()
    if not result['exit']['finalize_reply_seen']:
        console('PDTF exit unconfirmed. Transfer record saved.', failed=True, file=sys.stderr, flush=True)


def reset_usb_snapshot(args, pid):
    core,util,backend = probe.backend()
    devices = list(core.find(find_all=True,backend=backend,idVendor=args.vid,idProduct=pid) or [])
    try:
        if len(devices) > 1:
            raise FormatError('multiple matching handsets found')
        if not devices:
            return None
        dev = devices[0]
        ports = getattr(dev,'port_numbers',None)
        return {'bus':getattr(dev,'bus',None),'address':getattr(dev,'address',None),
                'ports':list(ports) if ports else None}
    finally:
        for dev in devices:
            util.dispose_resources(dev)


def wait_reset_reboot(args,before,result,checkpoint):
    core,util,backend = probe.backend()
    target = result['normal_pid']
    deadline = time.monotonic()+args.reboot_timeout
    while time.monotonic() < deadline:
        devices = []
        try:
            devices = list(core.find(find_all=True,backend=backend,idVendor=args.vid,idProduct=args.pid) or [])
            if len(devices) > 1:
                raise FormatError('multiple matching PDTF devices during reboot')
            if not devices:
                result['usb_disappearance_seen'] = True
            elif target == args.pid and before['address'] is not None:
                dev = devices[0]
                current_address = getattr(dev,'address',None)
                if (current_address is not None and getattr(dev,'bus',None) == before['bus']
                        and current_address != before['address']):
                    result['usb_address_changed'] = True
            if target != args.pid:
                for dev in devices:
                    util.dispose_resources(dev)
                devices = []
                devices = list(core.find(find_all=True,backend=backend,idVendor=args.vid,idProduct=target) or [])
            if len(devices) > 1:
                raise FormatError('multiple normal-mode handsets during reboot')
            transitioned = result['usb_disappearance_seen'] or result['usb_address_changed']
            if transitioned and devices:
                dev = devices[0]
                ports = getattr(dev,'port_numbers',None)
                if before['ports'] and (getattr(dev,'bus',None) != before['bus']
                        or not ports or list(ports) != before['ports']):
                    raise FormatError('reappeared handset is on a different USB port')
                result['usb_reappearance_seen'] = True
                remaining = deadline-time.monotonic()
                if remaining <= 0:
                    break
                raw = bytes(dev.ctrl_transfer(0xc1,0x61,0,0,64,
                            timeout=max(1,min(args.timeout,int(remaining*1000)))))
                result['normal_capability_hex'] = raw.hex()
                if raw and raw[0] == len(raw) and 0xc0 in raw[1:]:
                    result.update(reboot_confirmed=True,post_reboot_usb_verified=True)
                    result.pop('last_observation_error',None)
                    checkpoint()
                    return
                result['last_observation_error'] = 'normal USB C0 capability not confirmed'
        except OSError as exc:
            result['last_observation_error'] = repr(exc)
        finally:
            for dev in devices:
                util.dispose_resources(dev)
        checkpoint()
        time.sleep(.25)
    hint = ' (check --normal-pid)' if getattr(args,'vendor',None) != 'fujitsu' else ''
    raise TimeoutError('reset was acknowledged, but reboot/normal USB was not confirmed'+hint)


def reset_device(args,output=None,apply=False):
    model = device_name(getattr(args,'device',None))
    require_usb_ids(args)
    if not apply:
        raise FormatError('reset requires --yes; user data will be erased')
    validate_protocol(args)
    identity = getattr(args,'id',DEFAULT_ID)
    codec.set_id(identity, max_len=max_id_length(args))
    reboot_timeout = getattr(args,'reboot_timeout',120)
    if not math.isfinite(reboot_timeout) or not 1 <= reboot_timeout <= 600:
        raise FormatError('reset reboot timeout must be in 1..600 seconds')
    if (not 1 <= args.timeout <= 60000 or not math.isfinite(args.response_timeout)
            or args.response_timeout <= 0 or not math.isfinite(args.transfer_timeout)
            or args.transfer_timeout <= 0 or not math.isfinite(args.entry_wait)
            or not 10 <= args.entry_wait <= 300):
        raise FormatError('reset timeout parameters are out of range')
    normal_pid = getattr(args,'normal_pid',None)
    if getattr(args,'vendor',None) == 'fujitsu' and normal_pid is not None:
        raise FormatError('--normal-pid is for Sharp only; Fujitsu retains the supplied PID')
    if normal_pid is not None and (type(normal_pid) is not int or not 0 <= normal_pid <= 65535):
        raise FormatError('normal PID must be in 0..65535')
    args.reboot_timeout = reboot_timeout
    root = Path(output or ('logs/symbian-reset-'+str(time.time_ns())))
    root.mkdir(parents=True,exist_ok=False)
    log = Log(root,save_log=args.savelog,verbose=args.verbose)
    result = dict(protocol=PROTOCOL,device=model,operation='reset',output=str(root.resolve()),
                  identity=identity,vid=args.vid,pdtf_pid=args.pid,
                  normal_pid=args.pid if normal_pid is None else normal_pid,
                  reset_attempted=False,reset_written=False,reset_acknowledged=False,
                  finalize_attempted=False,complete=False,reboot_confirmed=False,
                  usb_disappearance_seen=False,usb_address_changed=False,usb_reappearance_seen=False,
                  post_reboot_usb_verified=False,
                  put_performed=False)
    def checkpoint():
        write_report(root/'result.log',result)
    checkpoint()
    try:
        console('PDTF reset will erase user data.', file=sys.stderr, flush=True)
        enter(args,root,'import')
        before = reset_usb_snapshot(args,args.pid)
        if before is None:
            raise FormatError('PDTF handset not found')
        if result['normal_pid'] != args.pid and reset_usb_snapshot(args,result['normal_pid']) is not None:
            raise FormatError('normal PID already present before reset')
        with Session(args,log) as session:
            session.initialize(1,identity)
            console('Resetting handset...', file=sys.stderr, flush=True)
            result['reset_attempted'] = True
            checkpoint()
            session.send(codec.reset_for_restore())
            result['reset_written'] = True
            checkpoint()
            session.wait('reset-accepted',args.transfer_timeout)
            result['reset_acknowledged'] = True
            checkpoint()
            result['finalize_attempted'] = True
            checkpoint()
            result['exit'] = session.finish()
            checkpoint()
        if not result['exit'].get('request_attempted'):
            raise FormatError('reset acknowledged, but exit was not attempted')
        wait_reset_reboot(args,before,result,checkpoint)
        result['complete'] = True
        return result
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        checkpoint()


def backup_capture(args,root,identity=None):
    device_name(getattr(args, 'device', None))
    require_usb_ids(args)
    validate_protocol(args)
    if identity is None:
        arg_id = getattr(args, 'id', None)
        identity = DEFAULT_ID if arg_id is None else arg_id
    codec.set_id(identity, max_len=max_id_length(args))
    selector, selector_is_file, selection_label = resolve_backup_selector(args)
    root = Path(root)
    root.mkdir(parents=True,exist_ok=True)
    invalidate_metadata(root/'capture.json')
    log = Log(root,save_log=args.savelog,verbose=args.verbose,capture=True)
    result = {'format':'SharpSymbianPdtfTool.capture.v1','protocol':PROTOCOL,'device':args.device,
              'identity':identity,'get_complete':False,'selection':selection_label,
              'selector_file':selector_is_file}
    digest = hashlib.sha256()
    sequence = size = 0
    final = False
    try:
        enter(args,root,'export')
        with Session(args,log) as session,bar(desc='Symbian backup',unit='B',unit_scale=True) as progress:
            session.initialize(0,identity)
            session.send(codec.get_request(selector,1,0,selector_file=selector_is_file))
            end = time.monotonic()+args.transfer_timeout
            with (root/'backup-stream.partial.bin').open('wb') as stream:
                while time.monotonic() < end:
                    row = codec.decode_device(session.next(args.response_timeout))
                    if row['kind'] == 'get-data':
                        if final or row['sequence'] != sequence+1:
                            raise FormatError('Symbian Get sequence mismatch')
                        stream.write(row['data']);stream.flush()
                        digest.update(row['data']);size += len(row['data']);sequence += 1
                        final = row['final'];progress.update(len(row['data']))
                        session.send(codec.get_ack(sequence))
                    elif row['kind'] == 'get-end' and final:
                        result['get_complete'] = True
                        break
                    else:
                        raise FormatError('unexpected Symbian Get reply: '+str(row))
            if not result['get_complete']:
                raise TimeoutError('Symbian Get total deadline exceeded')
            (root/'backup-stream.partial.bin').replace(root/'backup-stream.bin')
            result.update(stream_file='backup-stream.bin',bytes=size,sequence=sequence,sha256=digest.hexdigest())
            finish_transfer(session,result)
        return result
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        write_metadata(root/'capture.json',result)


def upload(args,root,output=None,apply=False,*,prepared_here=False):
    device_name(getattr(args, 'device', None))
    require_usb_ids(args)
    validate_protocol(args)
    plan = validate_plan(root,args.device,decrypt=not prepared_here)
    codec.set_id(plan['pdtf_id'], max_len=max_id_length(args))
    summary = {'protocol':PROTOCOL,'device':plan['device'],'bytes':plan['bytes'],
               'records':len(plan['records'])}
    if not apply:
        raise FormatError('restore requires --yes')
    destination = Path(output or ('logs/symbian-restore-'+str(time.time_ns())))
    destination.mkdir(parents=True,exist_ok=True)
    log = Log(destination,save_log=args.savelog,verbose=args.verbose)
    result = dict(summary,put_complete=False)
    try:
        enter(args,destination,'import')
        with Session(args,log) as session:
            session.initialize(1,plan['pdtf_id'])
            session.send(codec.reset_for_restore())
            session.wait('reset-accepted',args.transfer_timeout)
            session.send(codec.put_begin(1,0))
            reply = session.wait('put-ack')
            if reply['sequence'] != 0:
                raise FormatError('missing initial Put sequence-zero ACK')
            sequence = sent = 0
            deadline = time.monotonic()+args.transfer_timeout
            with (Path(root)/plan['stream_file']).open('rb') as stream,bar(total=plan['bytes'],desc='Symbian restore',unit='B',unit_scale=True) as progress:
                while data := stream.read(codec.MAX_DATA):
                    if time.monotonic() > deadline:
                        raise TimeoutError('Symbian Put total deadline exceeded')
                    sequence += 1
                    sent += len(data)
                    session.send(codec.put_data(sequence,data,final=sent==plan['bytes']))
                    reply = session.wait('put-ack')
                    if reply['sequence'] != sequence:
                        raise FormatError('Symbian Put ACK sequence mismatch')
                    progress.update(len(data))
            session.wait('put-end',args.transfer_timeout)
            result.update(put_complete=True,confirmed_bytes=sent,confirmed_fragments=sequence)
            finish_transfer(session,result)
        return result
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        write_report(destination/'result.log',result)
