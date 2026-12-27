"""Undo for the GBA/DS/PS1 scanners: remember the session before each refinement. GPL-3.0-or-later.

Mix into a scanner whose `self.session` is replaced by a fresh Session after every scan.
A refine step (round + 1) pushes the previous session; a first scan or reset clears the stack.
Undo restores the previous candidate list together with the snapshot it was compared against.
"""
UNDO_DEPTH = 6


class ScanHistory:
    @property
    def session(self):
        return self.__dict__.get('_session')

    @session.setter
    def session(self, new):
        old = self.__dict__.get('_session')
        history = self.__dict__.setdefault('_undo_stack', [])
        if (old is not None and old.candidates is not None and new.candidates is not None
                and new.round == old.round + 1 and new.round > 1):
            history.append(old)
            del history[:-UNDO_DEPTH]
        elif new.round <= 1:
            history.clear()
        self.__dict__['_session'] = new

    def undo_depth(self):
        return len(self.__dict__.get('_undo_stack', ()))

    def _undo_session(self):
        history = self.__dict__.get('_undo_stack', [])
        if not history:
            raise ValueError('Nothing to undo')
        self.__dict__['_session'] = history.pop()
        return self.__dict__['_session']
