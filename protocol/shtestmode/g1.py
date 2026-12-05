from .client import local_frame
from .g4 import G4Client, local_ok, version_ready


def _local_status_text(row, allowed):
    frames = row.get('frames', [])
    return (
        not row.get('remaining_hex')
        and len(frames) == 1
        and frames[0].get('kind') == 'local'
        and frames[0].get('status') == 0
        and frames[0].get('text', '').strip() in allowed
    )


class G1Client(G4Client):

    protocol = 'G1'

    def validate_local_command(self, text):
        commands = ('F001\r', 'F003\r', 'F184\r', 'F000 0\r', 'F000 *\r', 'F000 #\r')
        if text not in commands:
            raise ValueError('This operation is not supported on G1')

    def detect_existing_mode(self):
        try:
            row = self.request('F001/detect-existing-mode', local_frame(b'F001\r'))
        except TimeoutError:
            return False
        if version_ready(row):
            self.version_text = row['frames'][0].get('text', '').strip()
            self.prepared = True
            return True
        return _local_status_text(row, ('ERR', 'NON'))

    def prepare_session(self):
        if self.prepared:
            return True
        probe = self.request('F001/session-check', local_frame(b'F001\r'))
        if version_ready(probe):
            self.version_text = probe['frames'][0].get('text', '').strip()
            self.prepared = True
            return True
        if not _local_status_text(probe, ('ERR', 'NON')):
            return False
        if not local_ok(self.request('F184/session-prepare', local_frame(b'F184\r'))):
            raise RuntimeError('Could not prepare the G1 session')
        verified = self.request('F001/session-verify', local_frame(b'F001\r'))
        if not version_ready(verified):
            return False
        self.version_text = verified['frames'][0].get('text', '').strip()
        self.prepared = True
        return True
