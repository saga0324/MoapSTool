import re

from .client import local_frame
from .g4 import G4Client, local_ok, version_ready


class G3Client(G4Client):
    protocol = 'G3'

    def validate_local_command(self, text):
        commands = ('F001\r', 'F003\r', 'F194\r',
                    'F000 0\r', 'F000 *\r', 'F000 #\r',
                    'F950 S\r', 'F950 O\r', 'F950 DIR\r')
        navigation = (re.fullmatch(r'F950 CD [\x21-\x7e]+\r', text)
                      or text in tuple(f'F950 {drive}:\r' for drive in 'CDEZ'))
        filemgrkey = re.fullmatch(
            r'F952 (3|4) 00100001 (004|006) 1(?: ([0-9A-F]{2}))?\r', text)
        if filemgrkey:
            operation, offset, value = filemgrkey.groups()
            if (operation == '3' and value is not None
                    or operation == '4' and value is None
                    or operation == '4' and offset == '004' and value not in ('00', '01')
                    or operation == '4' and offset == '006' and value not in ('30', '39')):
                filemgrkey = None
        if text not in commands and not navigation and not filemgrkey:
            raise ValueError('This operation is not supported on G3')

    def prepare_session(self):
        if not local_ok(self.request('F194/preflight', local_frame(b'F194\r'))):
            return False
        if not self.prepared:
            row = self.request('F001/session-check', local_frame(b'F001\r'))
            if not version_ready(row):
                raise RuntimeError('not confirm Maker mode')
            self.version_text = row['frames'][0]['text'].strip()
            self.prepared = True
        return True
