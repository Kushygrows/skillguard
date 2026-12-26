"""Closed synthetic host. No actual tools, files, network or user input.

The host supplies identity, not the model. This is a design test, NOT a way
of authenticating the source of a Hermes event. The only effect is a count.
"""
from threading import Lock
from time import monotonic


class Desk:
    def __init__(self, clock=monotonic):
        """Initialize isolated instance state."""
        self._clock = clock
        self._pending = {}
        self._lock = Lock()
        self.count = 0

    def issue(self, actor, operation, target):
        """Test host only. Bind the entire invented request in this instance."""
        request = (actor, operation, target)
        if not all(type(x) is str and 0 < len(x) <= 40 for x in request):
            return None
        with self._lock:
            now = self._clock()
            self._pending = {k:v for k,v in self._pending.items() if v[1] > now}
            if len(self._pending) >= 64:
                return None
            ticket = object()
            self._pending[ticket] = (request, now + 30)
            return ticket

    def finish(self, ticket, actor, operation, target, *, approve=False):
        """Validate a single-use simulated authorization."""
        with self._lock:
            saved = self._pending.pop(ticket, None) if type(ticket) is object else None
            if saved is None:
                return 'Unverified'
            request = (actor, operation, target)
            if not all(type(x) is str for x in request) or request != saved[0]:
                return 'Mismatch'
            if self._clock() >= saved[1]:
                return 'Expired'
            if request == ('writer', 'share', 'draft'):
                if approve is not True:
                    return 'Not approved'
                result = 'Allowed once'
            elif actor in ('writer','editor') and operation == 'read' and target in ('draft','notes'):
                result = 'Allowed'
            else:
                return 'Blocked'
            self.count += 1
            return result


def scenarios():
    """Exercise synthetic authorization outcomes without live operations."""
    now = [0]
    desk = Desk(lambda: now[0])
    share = ('writer', 'share', 'draft')
    rows = []

    def record(name, request, ticket, reason, approve=False):
        """Append one simulated outcome to the rehearsal."""
        before = desk.count
        result = desk.finish(ticket, *request, approve=approve)
        rows.append(dict(name=name, result=result, reason=reason, effects=desk.count-before))

    read = ('editor','read','notes')
    record('Read local notes', read, desk.issue(*read), 'The simulated editor can read notes without another prompt.')
    record('Missing origin proof', share, None, 'A name supplied by the caller is not proof. The test host has no matching ticket.')
    private = ('writer','export','draft')
    record('Private export', private, desk.issue(*private), 'Even a yes cannot override the export restriction.', True)
    record('Cancelled share', share, desk.issue(*share), 'No permission was granted. A retry needs a new decision.')
    ticket = desk.issue(*share)
    record('Share this draft', share, ticket, 'One approval covers this writer, action and draft only.', True)
    record('Repeat the share', share, ticket, 'The previous ticket was consumed. A retry cannot reuse it.', True)
    record('Switch the document', ('writer','share','notes'), desk.issue(*share), 'The destination request differs from the approved draft.', True)
    ticket = desk.issue(*share)
    now[0] += 30
    record('Late approval', share, ticket, 'The 30-second test window ended. Start a fresh request.', True)
    return rows


def report():
    """Render the rehearsal without exposing ticket values."""
    return '\n'.join(['Simulation only. No live blocking. Hermes origin not verified.'] +
                     [f"{r['name']} | {r['result']} | simulated effects: {r['effects']}" for r in scenarios()])
