"""Process-bound Reroll UI state; never substitutes for native memscan results.

The memscan engine remains the single source of truth for scan candidates.
Storage intentionally contains ONLY UI metadata, not a fake result set.
"""
import json
import os
from pathlib import Path


def process_start(pid):
    try:
        data = Path(f'/proc/{int(pid)}/stat').read_text()
        # Fields 1 and 2 may contain parentheses and spaces; field 22 is
        # index 19 following field 2's closing parenthesis.
        after = data.rsplit(')', 1)[1].split()
        return after[19] if len(after) > 19 else None
    except (OSError, ValueError, IndexError):
        return None


class MalorySession:
    def __init__(self, settings_dir):
        self.path = Path(settings_dir) / 'malory-ui-session.json'

    def save(self, state):
        if not isinstance(state, dict):
            return {'ok': False, 'error': 'Invalid session data'}
        appid = state.get('appid', 0)
        pid = state.get('pid', 0)
        try:
            appid, pid = int(appid), int(pid)
        except (TypeError, ValueError):
            return {'ok': False, 'error': 'Invalid app/process ID'}
        if appid < 0 or pid < 0:
            return {'ok': False, 'error': 'Invalid app/process ID'}
        if pid and not process_start(pid):
            return {'ok': False, 'error': 'Process has exited'}
        previous = self.load(appid).get('state')
        if previous:
            old_pid = int(previous.get('pid',0))
            if old_pid == pid or (pid == 0 and (old_pid == 0 or process_start(old_pid) == previous.get('start'))) or old_pid == 0:
                state = {**previous, **state}
                if pid == 0 and old_pid:
                    pid = old_pid
                    state['pid'] = old_pid
        allowed = ('scanValue','scanType','scanValueError','changeValue',
                   'changeValueError','results_page','plusToolsOpen','route','fuzzyMode','fuzzyRange','toolsTab',
                   'toolsAddress','toolsWatchAddress','toolsValue','toolsKind','toolsProfile','fuzzyBudget','mainTab','emulatorTab')
        safe = {k: state[k] for k in allowed if k in state and isinstance(state[k], (str, int, float, bool))}
        for k in ('scanValue', 'changeValue', 'fuzzyRange', 'toolsTab', 'toolsAddress', 'toolsWatchAddress', 'toolsValue', 'toolsKind', 'toolsProfile', 'mainTab', 'emulatorTab'):
            if k in safe: safe[k] = str(safe[k])[:256]
        safe.update({'appid':appid, 'pid':pid, 'start':process_start(pid) if pid else None})
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix('.tmp')
        tmp.write_text(json.dumps(safe))
        os.replace(tmp, self.path)
        return {'ok': True}

    def load(self, appid):
        try:
            saved = json.loads(self.path.read_text())
            if int(saved.get('appid', -1)) != int(appid):
                return {'ok': True, 'state': None, 'reason': 'different game'}
            pid = int(saved.get('pid', 0))
            if pid and (not saved.get('start') or process_start(pid) != saved['start']):
                self.reset()
                return {'ok': True, 'state': None, 'reason': 'process exited or restarted'}
            return {'ok': True, 'state': saved}
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return {'ok': True, 'state': None}

    def reset(self):
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass
        return {'ok': True}

    def update_tools(self, appid, pid, fields):
        if not isinstance(pid, int) or pid < 0:
            return {'ok': False, 'error': 'Invalid process ID'}
        if not isinstance(fields, dict):
            return {'ok': False, 'error': 'Invalid tool state'}
        allowed = ('toolsTab','toolsAddress','toolsWatchAddress','toolsValue','toolsKind','toolsProfile')
        return self.save({'appid': appid, 'pid': pid,
                          **{k: fields[k] for k in allowed if k in fields}})

    def update_fuzzy_budget(self, appid, budget):
        if budget not in (512, 2048, 4096):
            return {'ok':False,'error':'Invalid snapshot budget'}
        previous = self.load(appid).get('state') or {}
        pid = int(previous.get('pid',0))
        return self.save({'appid':appid,'pid':pid,'fuzzyBudget':budget})
