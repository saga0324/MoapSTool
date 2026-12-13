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
import protocol.shtestmode.pdtp_codec as pdtp_codec
import protocol.shtestmode.sony_pdtf_codec as sony_codec
from crypto.misty1 import FormatError
import crypto.symbian_cp as symbian_cp
from protocol.logging import ToolLog
from protocol.makercmd.profiles import PROTOCOLS as FUJITSU_PROTOCOLS, G2_USB_PROTOCOLS, G3_USB_PROTOCOLS
from crypto.models import DEFAULT_ID, device_name
from common.cli import require_usb_ids
from common.progress import bar
from function.symbian_archive import PROTOCOL, validate_plan
import function.sharp_g3_archive as sharp_g3_archive
import function.sony_g2_archive as sony_g2_archive

REBOOT_SETTLE_SECONDS = 60
SHARP_G3_REBOOT_SETTLE_SECONDS = 30
SHARP_PDTP_PROTOCOLS = ('G1', 'G3')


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
        if protocol not in ('G1', 'G3', 'G4', 'G5'):
            raise FormatError('Sharp PDTF supports --protocol G1|G3|G4|G5')
        return protocol
    if vendor == 'sony':
        if protocol != 'G2':
            raise FormatError('Sony PDTF requires --protocol G2')
        return protocol
    if protocol not in FUJITSU_PROTOCOLS:
        raise FormatError('unsupported PDTF protocol')
    return protocol


def uses_g2_protocol(args):
    protocol = validate_protocol(args)
    vendor = getattr(args, 'vendor', None)
    if vendor == 'fujitsu':
        return protocol in G2_USB_PROTOCOLS
    if vendor == 'sony':
        return protocol == 'G2'
    return False


def uses_g3_protocol(args):
    protocol = validate_protocol(args)
    vendor = getattr(args, 'vendor', None)
    if vendor == 'fujitsu':
        return protocol in G3_USB_PROTOCOLS
    if vendor is None:
        return protocol == 'G3'
    return False


def uses_sony_g2(args):
    return getattr(args, 'vendor', None) == 'sony' and validate_protocol(args) == 'G2'


def uses_sharp_pdtp(args):
    return getattr(args, 'vendor', None) == 'sharp' and validate_protocol(args) in SHARP_PDTP_PROTOCOLS


def uses_sharp_g3(args):
    return getattr(args, 'vendor', None) == 'sharp' and validate_protocol(args) == 'G3'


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
            if uses_sharp_pdtp(self.args) or uses_sharp_g4(self.args):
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
            if uses_g2_protocol(self.args):
                return self.open_g2(config)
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

    def open_g2(self, config):
        if self.args.interface != 0:
            brand = 'Sony G2' if uses_sony_g2(self.args) else 'Fujitsu G1/G2'
            raise FormatError(f'{brand} PDTF uses control interface 0')
        selected = probe.select_transport(config, 0, normal=True, model=0)
        self.usb.claim(selected)
        self.usb.negotiate(selected, cleanup=True, allow_closed=True)
        self.usb.negotiate(selected, mode=0xc0)
        self.selected = selected
        self.log.add('post_entry_g2_mcpc_c0', interface=0)
        return self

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
                raise FormatError(f'Sharp {validate_protocol(self.args)} Maker answered ModeInfo with '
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

    def finish(self, *, sony_mode_control=False):
        result = dict(request_attempted=True,request_written=False,finalize_reply_seen=False)
        try:
            if getattr(self, 'args', None) is not None and uses_sony_g2(self.args):
                if sony_mode_control:
                    self.send(sony_codec.mode_control(0))
                    result['request_written'] = True
                    reply = _wait_sony_g2(self, self.log, {'mode-control-reply', 'mode-change-zero'},
                                          min(self.args.response_timeout, 15.0),
                                          ignore_mode_zero=False)
                    if reply['kind'] == 'mode-control-reply':
                        if reply.get('status', 0) != 0:
                            raise FormatError(f"Sony G2 PDTF mode_control(0) rejected: status=0x{reply['status']:02X}")
                        result['mode_control_acknowledged'] = True
                        self.send(sony_codec.mode_change_zero())
                        _wait_sony_g2(self, self.log, {'mode-change-zero'},
                                      min(self.args.response_timeout, 15.0),
                                      ignore_mode_zero=False)
                    result['finalize_reply_seen'] = True
                else:
                    self.send(sony_codec.mode_change_zero())
                    result['request_written'] = True
                    _wait_sony_g2(self, self.log, {'mode-change-zero'},
                                  min(self.args.response_timeout, 15.0),
                                  ignore_mode_zero=False)
                    result['finalize_reply_seen'] = True
            else:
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
    sharp_pdtp = uses_sharp_pdtp(args)
    sharp_g4 = uses_sharp_g4(args)
    sony_g2 = uses_sony_g2(args)
    if args.in_pdtf:
        return
    console('Requesting PDTF mode...', file=sys.stderr, flush=True)
    destination = Path(root)/('entry-'+str(time.time_ns()))
    command = ['enter','--vid',hex(args.vid),'--pid',hex(args.pid),'--interface',str(args.interface),
               '--set-configuration','1','--fresh-session','--switch-pdtf',
               '--listen-seconds',str(args.entry_wait), '--request',direction,
               '--output',str(destination)]
    if sharp_pdtp or sharp_g4:
        command.extend(['--preflight-at', '--require-preparation', '--switch-selector', '0x81'])
        if direction == 'export':
            command.append('--preflight-status')
    elif sony_g2:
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
        seconds = SHARP_G3_REBOOT_SETTLE_SECONDS if sharp_pdtp else REBOOT_SETTLE_SECONDS
        settle('USB reconnected. Startup wait', seconds)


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


def finish_transfer(session,result,**finish_kwargs):
    console('Exiting PDTF after transfer...', file=sys.stderr, flush=True)
    result['exit'] = session.finish(**finish_kwargs)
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
    if uses_sharp_pdtp(args):
        raise FormatError('Sharp G1/G3 PDTP reset is not implemented yet')
    if uses_sony_g2(args):
        return reset_device_sony_g2(args, output, apply=apply)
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


def _wait_g3(session, log, expected_kinds, seconds, *, ignore_mode_zero=True, protocol='G3'):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        payload = session.next(max(0.001, deadline - time.monotonic()))
        row = pdtp_codec.decode_device(payload, protocol=protocol)
        if ignore_mode_zero and row['kind'] == 'mode-change-zero':
            log.add('other_reply', kind=row['kind'], mode_raw=row['mode_raw'], payload_hex=row['payload_hex'])
            continue
        if row['kind'] == 'cancel':
            raise FormatError(f'Sharp {protocol} PDTP cancelled by handset: ' + str(row))
        if row.get('fatal'):
            raise FormatError(f'Sharp {protocol} PDTP fatal device status: '
                              + str({k: v for k, v in row.items() if k != 'data'}))
        if row['kind'] in expected_kinds:
            return row
        log.add('other_reply', **{k: v for k, v in row.items() if k != 'data'})
    raise TimeoutError(f'Sharp {protocol} PDTP expected reply not received')


def _wait_sharp_pdtp_ready(session, log, protocol, response_timeout):
    try:
        _wait_g3(session, log, {'mode-change-zero'}, 3.0, ignore_mode_zero=False, protocol=protocol)
    except TimeoutError:
        pass
    ready_deadline = time.monotonic() + response_timeout
    ready = False
    while time.monotonic() < ready_deadline:
        session.send(pdtp_codec.init_check(protocol))
        init_reply = _wait_g3(
            session, log, {'init-reply'}, max(0.001, ready_deadline - time.monotonic()),
            protocol=protocol,
        )
        if init_reply['status'] == 0:
            ready = True
            break
        if init_reply['status'] == 0x10:
            log.add('g3_init_waiting', status=init_reply['status'])
            remaining = ready_deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(1.0, remaining))
            continue
        raise FormatError(f"Sharp {protocol} PDTP init check rejected: status=0x{init_reply['status']:02X}")
    if not ready:
        raise TimeoutError(f'Sharp {protocol} PDTP application did not become ready (init status=0x10)')


def backup_capture_sharp_g3(args, root, identity):
    protocol = validate_protocol(args)
    if getattr(args, 'select', None) or getattr(args, 'select_list', None) or getattr(args, 'selector_file', None):
        raise FormatError(f'Sharp {protocol} PDTP transfers the full handset manifest automatically; '
                          '--select/--select-list/--selector-file are not supported')
    device_name(getattr(args, 'device', None))
    require_usb_ids(args)
    pdtp_codec.validate_identity(identity)
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    invalidate_metadata(root / 'capture.json')
    log = Log(root, save_log=args.savelog, verbose=args.verbose, capture=True)
    result = {
        'format': sharp_g3_archive.CAPTURE_FORMAT,
        'protocol': sharp_g3_archive.PROTOCOL,
        'pdtp_protocol': protocol,
        'device': args.device,
        'identity': identity,
        'get_complete': False,
    }
    digest = hashlib.sha256()
    size = frames = 0
    warnings = []
    try:
        enter(args, root, 'export')
        with Session(args, log) as session, bar(desc=f'Sharp {protocol} PDTP backup', unit='B', unit_scale=True) as progress:
            _wait_sharp_pdtp_ready(session, log, protocol, args.response_timeout)
            session.send(pdtp_codec.start_session(pdtp_codec.MODE_TRANSFER, identity, protocol=protocol))
            _wait_g3(session, log, {'start-reply'}, args.response_timeout, protocol=protocol)
            session.send(pdtp_codec.transfer_info(protocol))
            info = _wait_g3(session, log, {'transfer-info'}, args.response_timeout, protocol=protocol)
            result['handset_timestamp'] = info.get('timestamp', '')

            end = time.monotonic() + args.transfer_timeout
            with (root / 'backup-stream.partial.bin').open('wb') as stream:
                while time.monotonic() < end and not result['get_complete']:
                    burst = bytearray() if protocol == 'G1' else None
                    session.send(pdtp_codec.get_data(protocol))
                    while time.monotonic() < end:
                        row = _wait_g3(
                            session, log,
                            {'get-data-more', 'get-data-burst-end'},
                            args.response_timeout,
                            protocol=protocol,
                        )
                        data = row['data']
                        if data:
                            frames += 1
                            if burst is not None:
                                burst.extend(data)
                            else:
                                stream.write(data)
                                stream.flush()
                                digest.update(data)
                                size += len(data)
                                progress.update(len(data))
                        if row['status']:
                            warning = {
                                'frame': frames,
                                'opcode': row['opcode'],
                                'status': row['status'],
                                'tail_flag': row['tail_flag'],
                            }
                            warnings.append(warning)
                            log.add('g3_warning', **warning)
                        if row['kind'] == 'get-data-more':
                            continue
                        if not row['final'] and not row['more']:
                            raise FormatError(f'unexpected Sharp {protocol} PDTP burst end flag: '
                                              + str({k: v for k, v in row.items() if k != 'data'}))
                        if burst is not None:
                            chunk = pdtp_codec.decode_g1_get_data_burst(bytes(burst))
                            if chunk:
                                stream.write(chunk)
                                stream.flush()
                                digest.update(chunk)
                                size += len(chunk)
                                progress.update(len(chunk))
                        if row['final']:
                            result['get_complete'] = True
                            break
                        if row['more']:
                            break
            if not result['get_complete']:
                raise TimeoutError(f'Sharp {protocol} PDTP Get total deadline exceeded')
            (root / 'backup-stream.partial.bin').replace(root / 'backup-stream.bin')
            session.send(pdtp_codec.end_mode(protocol))
            _wait_g3(session, log, {'end-reply'}, args.response_timeout, protocol=protocol)
            session.send(pdtp_codec.finish_session(0, protocol))
            _wait_g3(session, log, {'finish-reply'}, args.response_timeout, protocol=protocol)
            result.update(
                stream_file='backup-stream.bin',
                bytes=size,
                frames=frames,
                sha256=digest.hexdigest(),
                warnings=warnings,
            )
            finish_transfer(session, result)
        return result
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        write_metadata(root / 'capture.json', result)


def _wait_sony_g2(session, log, expected_kinds, seconds, *, ignore_mode_zero=True):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        payload = session.next(max(0.001, deadline - time.monotonic()))
        row = sony_codec.decode_device(payload)
        if row['kind'] in expected_kinds:
            return row
        if ignore_mode_zero and row['kind'] == 'mode-change-zero':
            log.add('other_reply', kind=row['kind'], mode_raw=row['mode_raw'], payload_hex=row['payload_hex'])
            continue
        log.add('other_reply', **{k: v for k, v in row.items() if k != 'data'})
    raise TimeoutError('Sony G2 PDTF expected reply not received')


def _sony_g2_request(session, log, wire, expected_kind, seconds, *, allow_statuses=(0,)):
    session.send(wire)
    row = _wait_sony_g2(session, log, {expected_kind}, seconds)
    if allow_statuses is not None and row['status'] not in allow_statuses:
        raise FormatError(
            f"Sony G2 PDTF {expected_kind} failed with status=0x{row['status']:02X}"
        )
    return row


def _sony_g2_poll_reset(session, log, deadline, response_timeout):
    while time.monotonic() < deadline:
        remaining = max(0.001, deadline - time.monotonic())
        reply = _sony_g2_request(
            session, log, sony_codec.poll_reset(), 'poll-reset-reply',
            min(response_timeout, remaining), allow_statuses=None,
        )
        if reply['status'] == 0:
            return reply
        if reply['status'] == 0xFF:
            time.sleep(min(1.0, max(0.05, deadline - time.monotonic())))
            continue
        raise FormatError(f"Sony G2 PDTF reset failed: status=0x{reply['status']:02X}")
    raise TimeoutError('Sony G2 PDTF reset polling timed out')


def reset_device_sony_g2(args, output=None, apply=False):
    model = device_name(getattr(args, 'device', None))
    require_usb_ids(args)
    if not apply:
        raise FormatError('reset requires --yes; user data will be erased')
    identity = getattr(args, 'id', DEFAULT_ID)
    sony_codec.validate_identity(identity)
    reboot_timeout = getattr(args, 'reboot_timeout', 120)
    if not math.isfinite(reboot_timeout) or not 1 <= reboot_timeout <= 600:
        raise FormatError('reset reboot timeout must be in 1..600 seconds')
    if (not 1 <= args.timeout <= 60000 or not math.isfinite(args.response_timeout)
            or args.response_timeout <= 0 or not math.isfinite(args.transfer_timeout)
            or args.transfer_timeout <= 0 or not math.isfinite(args.entry_wait)
            or not 10 <= args.entry_wait <= 300):
        raise FormatError('reset timeout parameters are out of range')
    normal_pid = getattr(args, 'normal_pid', None)
    if normal_pid is not None and (type(normal_pid) is not int or not 0 <= normal_pid <= 65535):
        raise FormatError('normal PID must be in 0..65535')
    args.reboot_timeout = reboot_timeout
    root = Path(output or ('logs/sony-g2-reset-' + str(time.time_ns())))
    root.mkdir(parents=True, exist_ok=False)
    log = Log(root, save_log=args.savelog, verbose=args.verbose)
    result = dict(
        protocol=sony_g2_archive.PROTOCOL, device=model, operation='reset',
        output=str(root.resolve()), identity=identity, vid=args.vid,
        pdtf_pid=args.pid, normal_pid=args.pid if normal_pid is None else normal_pid,
        reset_attempted=False, reset_written=False, reset_acknowledged=False,
        finalize_attempted=False, complete=False, reboot_confirmed=False,
        usb_disappearance_seen=False, usb_address_changed=False,
        usb_reappearance_seen=False, post_reboot_usb_verified=False,
        put_performed=False,
    )

    def checkpoint():
        write_report(root / 'result.log', result)

    checkpoint()
    try:
        console('Sony G2 PDTF reset will erase user data.', file=sys.stderr, flush=True)
        enter(args, root, 'reset')
        before = reset_usb_snapshot(args, args.pid)
        if before is None:
            raise FormatError('PDTF handset not found')
        if result['normal_pid'] != args.pid and reset_usb_snapshot(args, result['normal_pid']) is not None:
            raise FormatError('normal PID already present before reset')
        with Session(args, log) as session:
            try:
                _wait_sony_g2(session, log, {'mode-change-zero'}, 3.0, ignore_mode_zero=False)
            except TimeoutError:
                pass
            console('Polling Sony G2 PDTF reset completion...', file=sys.stderr, flush=True)
            result['reset_attempted'] = True
            result['reset_written'] = True
            checkpoint()
            _sony_g2_poll_reset(session, log, time.monotonic() + args.transfer_timeout, args.response_timeout)
            result['reset_acknowledged'] = True
            checkpoint()
            result['finalize_attempted'] = True
            checkpoint()
            result['exit'] = session.finish(sony_mode_control=True)
            checkpoint()
        if not result['exit'].get('request_attempted'):
            raise FormatError('reset acknowledged, but exit was not attempted')
        wait_reset_reboot(args, before, result, checkpoint)
        result['complete'] = True
        return result
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        checkpoint()


def backup_capture_sony_g2(args, root, identity):
    if getattr(args, 'select', None) or getattr(args, 'select_list', None) or getattr(args, 'selector_file', None):
        raise FormatError('Sony G2 PDTF transfers the full handset manifest automatically; '
                          '--select/--select-list/--selector-file are not supported')
    device_name(getattr(args, 'device', None))
    require_usb_ids(args)
    sony_codec.validate_identity(identity)
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    invalidate_metadata(root / 'capture.json')
    log = Log(root, save_log=args.savelog, verbose=args.verbose, capture=True)
    result = {
        'format': sony_g2_archive.CAPTURE_FORMAT,
        'protocol': sony_g2_archive.PROTOCOL,
        'pdtf_protocol': 'G2',
        'device': args.device,
        'identity': identity,
        'get_complete': False,
    }
    digest_h = hashlib.sha256()
    size = frames = containers = 0
    try:
        enter(args, root, 'export')
        with Session(args, log) as session, bar(desc='Sony G2 PDTF backup', unit='B', unit_scale=True) as progress:
            try:
                _wait_sony_g2(session, log, {'mode-change-zero'}, 3.0, ignore_mode_zero=False)
            except TimeoutError:
                pass
            _sony_g2_request(session, log, sony_codec.set_id(identity), 'set-id-reply', args.response_timeout)
            _sony_g2_request(session, log, sony_codec.scan_request(), 'scan-reply',
                             max(args.response_timeout, 120.0))
            time_reply = _sony_g2_request(session, log, sony_codec.get_time(), 'get-time-reply',
                                          args.response_timeout)
            if 'raw_time' in time_reply:
                result['handset_time'] = {
                    'year': time_reply['year'], 'month': time_reply['month'], 'day': time_reply['day'],
                    'hour': time_reply['hour'], 'minute': time_reply['minute'], 'second': time_reply['second'],
                }

            end = time.monotonic() + args.transfer_timeout
            first = True
            with (root / 'backup-stream.partial.bin').open('wb') as stream:
                while time.monotonic() < end and not result['get_complete']:
                    session.send(sony_codec.get_first() if first else sony_codec.get_next())
                    first = False
                    row = _wait_sony_g2(session, log, {'get-data', 'get-end'},
                                        min(args.response_timeout, max(0.001, end - time.monotonic())))
                    if row['kind'] == 'get-end':
                        if row['status'] != 0:
                            raise FormatError(f"Sony G2 PDTF get-end error: status=0x{row['status']:02X}")
                        result['get_complete'] = True
                        break
                    if row['status'] != 0:
                        raise FormatError(f"Sony G2 PDTF get-data error: status=0x{row['status']:02X}")
                    data = row['data']
                    if data:
                        frames += 1
                        stream.write(data)
                        stream.flush()
                        digest_h.update(data)
                        size += len(data)
                        progress.update(len(data))
                    if row['last_fragment']:
                        containers += 1
            if not result['get_complete']:
                raise TimeoutError('Sony G2 PDTF Get total deadline exceeded')
            (root / 'backup-stream.partial.bin').replace(root / 'backup-stream.bin')
            result.update(
                stream_file='backup-stream.bin',
                bytes=size,
                frames=frames,
                containers=containers,
                sha256=digest_h.hexdigest(),
            )
            finish_transfer(session, result)
        return result
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        write_metadata(root / 'capture.json', result)


def upload_sony_g2(args, root, output=None, apply=False, *, prepared_here=False):
    device_name(getattr(args, 'device', None))
    require_usb_ids(args)
    plan = sony_g2_archive.validate_plan(root, args.device, decrypt=not prepared_here)
    sony_codec.validate_identity(plan['pdtf_id'])
    if not apply:
        raise FormatError('restore requires --yes')
    destination = Path(output or ('logs/sony-g2-restore-' + str(time.time_ns())))
    destination.mkdir(parents=True, exist_ok=True)
    log = Log(destination, save_log=args.savelog, verbose=args.verbose)
    result = {
        'protocol': sony_g2_archive.PROTOCOL,
        'pdtf_protocol': 'G2',
        'device': plan['device'],
        'identity': plan['pdtf_id'],
        'bytes': plan['bytes'],
        'records': len(plan['records']),
        'put_complete': False,
    }
    try:
        enter(args, destination, 'import')
        with Session(args, log) as session, bar(total=plan['bytes'], desc='Sony G2 PDTF restore', unit='B', unit_scale=True) as progress:
            try:
                _wait_sony_g2(session, log, {'mode-change-zero'}, 3.0, ignore_mode_zero=False)
            except TimeoutError:
                pass
            _sony_g2_poll_reset(session, log, time.monotonic() + args.transfer_timeout, args.response_timeout)
            _sony_g2_request(session, log, sony_codec.mode_control(1), 'mode-control-reply', args.response_timeout)
            _sony_g2_request(session, log, sony_codec.set_id(plan['pdtf_id']), 'set-id-reply', args.response_timeout)
            total_kb = (plan['bytes'] + 1023) // 1024
            _sony_g2_request(session, log, sony_codec.set_total_size_kb(total_kb),
                             'set-total-size-reply', args.response_timeout)

            raw_stream = (Path(root) / plan['stream_file']).read_bytes()
            frames = 0
            deadline = time.monotonic() + args.transfer_timeout
            for row in plan['records']:
                cp_blob = raw_stream[row['offset']:row['offset'] + row['size']]
                for wire, more, chunk_len in sony_codec.iter_put_cp_frames(cp_blob):
                    if time.monotonic() > deadline:
                        raise TimeoutError('Sony G2 PDTF Put total deadline exceeded')
                    remaining = max(0.001, deadline - time.monotonic())
                    wait_sec = min(remaining, max(args.response_timeout, 120.0) if not more else args.response_timeout)
                    _sony_g2_request(session, log, wire, 'put-reply', wait_sec)
                    frames += 1
                    progress.update(chunk_len)

            _sony_g2_request(session, log, sony_codec.set_time(), 'set-time-reply', args.response_timeout)
            _sony_g2_request(session, log, sony_codec.finalize_restore(0), 'finalize-restore-reply',
                             args.response_timeout)
            _sony_g2_request(session, log, sony_codec.restore_status_request(), 'restore-status-reply',
                             args.response_timeout)
            result.update(
                put_complete=True,
                confirmed_bytes=plan['bytes'],
                confirmed_frames=frames,
            )
            finish_transfer(session, result, sony_mode_control=True)
        return result
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        write_report(destination / 'result.log', result)


def backup_capture(args,root,identity=None):
    device_name(getattr(args, 'device', None))
    require_usb_ids(args)
    validate_protocol(args)
    if identity is None:
        arg_id = getattr(args, 'id', None)
        identity = DEFAULT_ID if arg_id is None else arg_id
    if uses_sharp_pdtp(args):
        return backup_capture_sharp_g3(args, root, identity)
    if uses_sony_g2(args):
        return backup_capture_sony_g2(args, root, identity)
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


def upload_sharp_pdtp(args, root, output=None, apply=False, *, prepared_here=False):
    device_name(getattr(args, 'device', None))
    require_usb_ids(args)
    protocol = validate_protocol(args)
    plan = sharp_g3_archive.validate_plan(root, args.device, decrypt=not prepared_here)
    pdtp_codec.validate_identity(plan['pdtf_id'])
    if not apply:
        raise FormatError('restore requires --yes')
    destination = Path(output or ('logs/sharp-pdtp-restore-' + str(time.time_ns())))
    destination.mkdir(parents=True, exist_ok=True)
    log = Log(destination, save_log=args.savelog, verbose=args.verbose)
    result = {
        'protocol': sharp_g3_archive.PROTOCOL,
        'pdtp_protocol': protocol,
        'device': plan['device'],
        'identity': plan['pdtf_id'],
        'bytes': plan['bytes'],
        'records': len(plan['records']),
        'put_complete': False,
    }
    try:
        enter(args, destination, 'import')
        with Session(args, log) as session, bar(total=plan['bytes'], desc=f'Sharp {protocol} PDTP restore', unit='B', unit_scale=True) as progress:
            _wait_sharp_pdtp_ready(session, log, protocol, args.response_timeout)
            session.send(pdtp_codec.start_session(pdtp_codec.MODE_RESTORE, plan['pdtf_id'], protocol=protocol))
            start_reply = _wait_g3(session, log, {'start-reply'}, args.response_timeout, protocol=protocol)
            if start_reply['status'] != 0:
                raise FormatError(f"Sharp {protocol} PDTP restore start rejected: status=0x{start_reply['status']:02X}")
            timestamp = time.strftime('%Y%m%d%H%M%SZ', time.gmtime())
            result['host_timestamp'] = timestamp
            session.send(pdtp_codec.restore_info(timestamp, protocol=protocol))
            info_reply = _wait_g3(session, log, {'restore-info'}, args.response_timeout, protocol=protocol)
            if info_reply['status'] != 0:
                raise FormatError(f"Sharp {protocol} PDTP restore info rejected: status=0x{info_reply['status']:02X}")

            raw_stream = (Path(root) / plan['stream_file']).read_bytes()
            frames = 0
            warnings = []
            deadline = time.monotonic() + args.transfer_timeout
            for frame_bytes, tail_flag, progress_bytes in pdtp_codec.iter_put_data_frames(raw_stream, protocol=protocol):
                if time.monotonic() > deadline:
                    raise TimeoutError(f'Sharp {protocol} PDTP Put total deadline exceeded')
                session.send(frame_bytes)
                remaining = max(0.001, deadline - time.monotonic())
                wait_sec = min(remaining, max(args.response_timeout, 120.0) if tail_flag == pdtp_codec.PUT_TAIL_FINAL else args.response_timeout)
                reply = _wait_g3(session, log, {'put-reply'}, wait_sec, protocol=protocol)
                frames += 1
                if reply['status']:
                    warning = {
                        'frame': frames,
                        'opcode': reply['opcode'],
                        'status': reply['status'],
                        'tail_flag': reply['tail_flag'],
                    }
                    warnings.append(warning)
                    log.add('pdtp_put_warning', **warning)
                if reply['tail_flag'] != tail_flag:
                    raise FormatError(
                        f"Sharp {protocol} PDTP put-reply tail_flag mismatch: "
                        f"expected 0x{tail_flag:02X}, got 0x{reply['tail_flag']:02X}"
                    )
                if progress_bytes:
                    progress.update(progress_bytes)

            result.update(
                put_complete=True,
                confirmed_bytes=len(raw_stream),
                confirmed_frames=frames,
                warnings=warnings,
            )
            session.send(pdtp_codec.end_mode(protocol))
            _wait_g3(session, log, {'end-reply'}, args.response_timeout, protocol=protocol)
            session.send(pdtp_codec.finish_session(0, protocol))
            _wait_g3(session, log, {'finish-reply'}, args.response_timeout, protocol=protocol)
            finish_transfer(session, result)
        return result
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        write_report(destination / 'result.log', result)


def upload(args,root,output=None,apply=False,*,prepared_here=False):
    device_name(getattr(args, 'device', None))
    require_usb_ids(args)
    validate_protocol(args)
    if uses_sharp_pdtp(args):
        return upload_sharp_pdtp(args, root, output, apply, prepared_here=prepared_here)
    if uses_sony_g2(args):
        return upload_sony_g2(args, root, output, apply, prepared_here=prepared_here)
    restore_meta_path = Path(root) / 'restore.json'
    if restore_meta_path.is_file():
        restore_meta = read_metadata(restore_meta_path)
        if (restore_meta.get('format') == 'SharpSymbianPdtfTool.restore.v1'
                and restore_meta.get('protocol') == PROTOCOL
                and restore_meta.get('validated')
                and restore_meta.get('device') == args.device
                and restore_meta.get('pdtf_id') is not None):
            codec.set_id(restore_meta['pdtf_id'], max_len=max_id_length(args))
    table = symbian_cp.SYMBIAN_G2_IDENTITY if uses_g2_protocol(args) else symbian_cp.IDENTITY
    plan = validate_plan(root,args.device,decrypt=not prepared_here,table=table)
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
