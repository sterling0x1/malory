import ctypes
import json
import os
import threading
from pathlib import Path

_native_lock = threading.RLock()
_selected_identity = None

def _selectable_identity(pid):
    from malory_process_finder import is_selectable_executable, _stat
    try:
        if not is_selectable_executable(pid):
            return None
        # The retained Go parser slices at IndexByte(cmdline, 0) unchecked.
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        if not raw or b"\0" not in raw:
            return None
        return str(_stat(pid)[19])
    except (OSError, ValueError, IndexError):
        return None


lib_path = os.path.join(os.path.dirname(__file__), "bin", "memscan.so")
lib = ctypes.CDLL(lib_path)

lib.Version.argtypes = []
lib.Version.restype = ctypes.c_void_p

lib.SetRenderResultsThreshold.argtypes = [ctypes.c_int]
lib.SetRenderResultsThreshold.restype = None

lib.Clear.argtypes = []
lib.Clear.restype = None

lib.ResetScan.argtypes = []
lib.ResetScan.restype = None

lib.GetGameProcesses.argtypes = [ctypes.c_int64]
lib.GetGameProcesses.restype = ctypes.c_void_p

lib.SelectGameProcess.argtypes = [ctypes.c_int64, ctypes.c_int]
lib.SelectGameProcess.restype = ctypes.c_void_p

lib.AutoSelectGameProcess.argtypes = [ctypes.c_int64]
lib.AutoSelectGameProcess.restype = ctypes.c_void_p

lib.FirstScan.argtypes = [ctypes.c_int64, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
lib.FirstScan.restype = ctypes.c_void_p

lib.NextScan.argtypes = [ctypes.c_char_p]
lib.NextScan.restype = ctypes.c_void_p

lib.UndoScan.argtypes = []
lib.UndoScan.restype = ctypes.c_void_p

lib.ChangeValues.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_int32), ctypes.c_int]
lib.ChangeValues.restype = ctypes.c_void_p

lib.RefreshValues.argtypes = []
lib.RefreshValues.restype = ctypes.c_void_p

lib.FuzzySetBudget.argtypes = [ctypes.c_int]
lib.FuzzySetBudget.restype = ctypes.c_void_p
lib.FuzzyCoverage.argtypes = [ctypes.c_char_p]
lib.FuzzyCoverage.restype = ctypes.c_void_p
lib.FuzzyStatus.argtypes = []
lib.FuzzyStatus.restype = ctypes.c_void_p
lib.FuzzyFirstScan.argtypes = [ctypes.c_int64, ctypes.c_int]
lib.FuzzyFirstScan.restype = ctypes.c_void_p
lib.FuzzyApplyRange.argtypes = [ctypes.c_char_p]
lib.FuzzyApplyRange.restype = ctypes.c_void_p
lib.FuzzyNextScan.argtypes = [ctypes.c_char_p]
lib.FuzzyNextScan.restype = ctypes.c_void_p

lib.FreeString.argtypes = [ctypes.c_void_p]
lib.FreeString.restype = None

class Memscan:
    @staticmethod
    def __call(func, *args):
        with _native_lock:
            ptr = func(*args)
            if not ptr:
                return None
            try:
                res_str = ctypes.string_at(ptr).decode('utf-8')
                return json.loads(res_str)
            finally:
                lib.FreeString(ptr)

    @staticmethod
    def version():
        return Memscan.__call(lib.Version)

    @staticmethod
    def set_render_results_threshold(value: int):
        Memscan.__call(lib.SetRenderResultsThreshold, value)

    @staticmethod
    def clear():
        lib.Clear()

    @staticmethod
    def reset_scan():
        lib.ResetScan()

    @staticmethod
    def get_game_processes(appid: int):
        # Never enter Go EnumDeckProcesses: one unrelated exiting task can abort
        # the entire Python host, which cannot catch a fatal Go runtime panic.
        from malory_process_finder import find_steam_game_processes
        return find_steam_game_processes(appid)

    @staticmethod
    def select_game_process(appid: int, pid: int):
        global _selected_identity
        with _native_lock:
            started = _selectable_identity(pid)
            if not started:
                return None
            chosen = Memscan.__call(lib.SelectGameProcess, appid, pid)
            if not isinstance(chosen, dict) or chosen.get('PID') != pid or _selectable_identity(pid) != started:
                _selected_identity = None
                return None
            _selected_identity = (int(appid), pid, started)
            return chosen

    @staticmethod
    def auto_select_game_process(appid: int):
        from malory_process_finder import best_game_process
        best = best_game_process(appid)
        return Memscan.select_game_process(appid, best['PID']) if best else None

    @staticmethod
    def _ready(appid):
        current = _selected_identity
        if current is None or current[0] != int(appid):
            if not Memscan.auto_select_game_process(appid):
                return False
            current = _selected_identity
        return bool(current and current[0] == int(appid) and _selectable_identity(current[1]) == current[2])

    @staticmethod
    def first_scan(appid: int, value: str, value_type: int, option: int):
        with _native_lock:
            if not Memscan._ready(appid):
                return None
            return Memscan.__call(lib.FirstScan, appid, value.encode('utf-8'), value_type, option)

    @staticmethod
    def next_scan(value: str):
        return Memscan.__call(lib.NextScan, value.encode('utf-8'))

    @staticmethod
    def undo_scan():
        return Memscan.__call(lib.UndoScan)

    @staticmethod
    def change_values(value: str, indexes: list):
        count = len(indexes)
        c_array = (ctypes.c_int32 * count)(*indexes)
        return Memscan.__call(lib.ChangeValues, value.encode('utf-8'), c_array, count)

    @staticmethod
    def refresh_values():
        return Memscan.__call(lib.RefreshValues)

    @staticmethod
    def fuzzy_set_budget(mebibytes: int):
        return Memscan.__call(lib.FuzzySetBudget, mebibytes)

    @staticmethod
    def fuzzy_coverage(address: str):
        return Memscan.__call(lib.FuzzyCoverage, address.encode('utf-8'))

    @staticmethod
    def fuzzy_status():
        return Memscan.__call(lib.FuzzyStatus)

    @staticmethod
    def fuzzy_first_scan(appid: int, value_type: int):
        with _native_lock:
            if not Memscan._ready(appid):
                return None
            return Memscan.__call(lib.FuzzyFirstScan, appid, value_type)

    @staticmethod
    def fuzzy_apply_range(value_range: str):
        return Memscan.__call(lib.FuzzyApplyRange, value_range.encode('utf-8'))

    @staticmethod
    def fuzzy_next_scan(mode: str):
        return Memscan.__call(lib.FuzzyNextScan, mode.encode('utf-8'))
